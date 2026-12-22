<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Service;

use Magento\Framework\App\CacheInterface;
use SamJUK\SecurityWebapi\Model\Config;

class IntegrationIpGuard
{
    private const SEEN_CACHE_TTL = 86400;
    private const DENIED_EVENT_TTL = 600;

    public function __construct(
        private readonly Config $config,
        private readonly IntegrationIpRules $rules,
        private readonly IntegrationIpSeen $seen,
        private readonly IpCidr $ipCidr,
        private readonly CacheInterface $cache,
        private readonly EventLogger $events
    ) {
    }

    /**
     * @return bool true when the request must be refused
     */
    public function check(int $integrationId, string $channel): bool
    {
        if ($integrationId <= 0) {
            return false;
        }

        $ip = $this->ipCidr->normaliseIp($this->events->clientIp()) ?? $this->events->clientIp();
        $this->trackNewIp($integrationId, $ip, $channel);

        $mode = $this->config->getIntegrationAllowlistMode();
        $allowed = $this->rules->forIntegration($integrationId);
        if ($mode === Config::MODE_OFF || $allowed === []) {
            return false;
        }

        foreach ($allowed as $cidr) {
            if ($this->ipCidr->matches($ip, $cidr)) {
                return false;
            }
        }

        if ($this->firstTimeWithin('denied', $integrationId, $ip, self::DENIED_EVENT_TTL)) {
            $this->events->high(
                'webapi.integration.ip_denied',
                sprintf('Integration #%d called %s from %s, outside its IP allowlist', $integrationId, $channel, $ip),
                ['integration_id' => $integrationId, 'ip' => $ip, 'channel' => $channel, 'mode' => $mode]
            );
        }

        return $mode === Config::MODE_BLOCK;
    }

    private function trackNewIp(int $integrationId, string $ip, string $channel): void
    {
        if ($this->config->getIntegrationNewIpMode() === Config::MODE_OFF
            || !$this->firstTimeWithin('seen', $integrationId, $ip, self::SEEN_CACHE_TTL)
        ) {
            return;
        }

        if ($this->seen->touch($integrationId, $ip, IntegrationIpSeen::WINDOW_SECONDS, time())) {
            $this->events->medium(
                'webapi.integration.new_ip',
                sprintf('Integration #%d used from %s, not seen for it in the last 30 days', $integrationId, $ip),
                ['integration_id' => $integrationId, 'ip' => $ip, 'channel' => $channel]
            );
        }
    }

    private function firstTimeWithin(string $what, int $integrationId, string $ip, int $ttl): bool
    {
        $key = 'samjuk_webapi_integration_' . $what . '_' . sha1($integrationId . '|' . $ip);
        if ($this->cache->load($key)) {
            return false;
        }
        $this->cache->save('1', $key, [], $ttl);
        return true;
    }
}
