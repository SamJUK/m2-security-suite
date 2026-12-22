<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Service;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\Serialize\Serializer\Json;
use SamJUK\SecurityAccount\Model\AttemptRecord;
use SamJUK\SecurityAccount\Model\Config;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt;
use SamJUK\SecurityBase\Model\Severity;

/**
 * Compares an admin's successful login with the /24 (IPv4) or /48 (IPv6) networks, and
 * optionally countries, of that admin's successful logins in the last 30 days. An admin with
 * no history is learning, not alerting.
 */
class AdminNetworks
{
    private const LOOKBACK = 30 * 86400;
    private const CACHE_PREFIX = 'samjuk_acct_admin_nets_';
    private const CACHE_TTL = 86400;

    public function __construct(
        private readonly Config $config,
        private readonly Attempt $attempts,
        private readonly CacheInterface $cache,
        private readonly Json $json,
        private readonly GeoCountry $geo,
        private readonly EventLogger $events
    ) {
    }

    /**
     * Call before the success is written, so the current login is not part of the history.
     */
    public function check(AttemptRecord $attempt): void
    {
        if ($attempt->userId === null
            || !$attempt->ipAttributable
            || $this->config->getAdminNewIpMode() === Config::MODE_OFF
        ) {
            return;
        }

        $known = $this->known($attempt->userId, $attempt->createdAt);
        $country = $this->geo->isEnabled() ? $this->geo->country($attempt->ip) : null;

        if ($known['prefixes'] !== [] && !in_array($attempt->ipPrefix, $known['prefixes'], true)) {
            $this->alert('account.admin.new_ip', sprintf(
                'Admin %s logged in from %s (%s), not seen for this admin in 30 days',
                $attempt->username,
                $attempt->ip,
                $attempt->ipPrefix
            ), $attempt, ['known_networks' => array_slice($known['prefixes'], 0, 20)]);
        }
        if ($country !== null && $known['countries'] !== [] && !in_array($country, $known['countries'], true)) {
            $this->alert('account.admin.new_country', sprintf(
                'Admin %s logged in from %s (%s), a country not seen for this admin in 30 days',
                $attempt->username,
                $country,
                $attempt->ip
            ), $attempt, ['country' => $country, 'known_countries' => $known['countries']]);
        }

        $known['prefixes'] = array_values(array_unique([...$known['prefixes'], $attempt->ipPrefix]));
        if ($country !== null) {
            $known['countries'] = array_values(array_unique([...$known['countries'], $country]));
        }
        $this->cache->save(
            $this->json->serialize($known),
            self::CACHE_PREFIX . $attempt->userId,
            [],
            $known['expires_at'] - $attempt->createdAt
        );
    }

    /**
     * @return array{prefixes: string[], countries: string[], expires_at: int}
     */
    private function known(int $userId, int $now): array
    {
        $cached = $this->cache->load(self::CACHE_PREFIX . $userId);
        if (is_string($cached) && $cached !== '') {
            $known = $this->json->unserialize($cached);
            if (is_array($known) && ($known['expires_at'] ?? 0) > $now) {
                return $known;
            }
        }

        $ips = $this->attempts->adminSuccessIps($userId, $now - self::LOOKBACK);
        $countries = $this->geo->isEnabled() ? array_filter(array_map(fn (string $ip) => $this->geo->country($ip), $ips)) : [];

        return [
            'expires_at' => $now + self::CACHE_TTL,
            'prefixes' => array_values(array_unique(array_map([Identity::class, 'ipPrefix'], $ips))),
            'countries' => array_values(array_unique($countries)),
        ];
    }

    private function alert(string $type, string $message, AttemptRecord $attempt, array $data): void
    {
        $this->events->log(Severity::MEDIUM, $type, $message, 'admin_user', $attempt->username, $data + [
            'user_id' => $attempt->userId,
            'ip' => $attempt->ip,
            'ip_prefix' => $attempt->ipPrefix,
            'channel' => $attempt->channel,
        ]);
    }
}
