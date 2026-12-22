<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Service;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\HTTP\Client\CurlFactory;
use SamJUK\SecurityAccount\Model\Config;
use SamJUK\SecurityBase\Model\Severity;

/**
 * Have I Been Pwned range lookup (k-anonymity): only the first five hex characters of the
 * password's SHA-1 leave the server, with Add-Padding so the response size says nothing
 * either. Range responses are cached for a day. The password, its hash and the prefix are
 * never stored or logged. Lookup faults fail open.
 */
class BreachedPassword
{
    public const MESSAGE = 'This password has appeared in a data breach, choose another.';

    private const URL = 'https://api.pwnedpasswords.com/range/';
    private const TIMEOUT = 2;
    private const CACHE_PREFIX = 'samjuk_acct_hibp_';
    private const CACHE_TTL = 86400;
    private const LOGIN_CHECK_TTL = 86400;

    public function __construct(
        private readonly Config $config,
        private readonly CurlFactory $curlFactory,
        private readonly CacheInterface $cache,
        private readonly AlertThrottle $throttle,
        private readonly EventLogger $events,
        private readonly Guard $guard
    ) {
    }

    /**
     * After a successful login; at most one lookup per account per day. Never refuses.
     */
    public function checkLogin(string $kind, ?int $userId, mixed $password, string $channel, ?string $username = null): void
    {
        $this->guard->run(function () use ($kind, $userId, $password, $channel, $username): void {
            if ($userId === null || !$this->isEnabled()) {
                return;
            }
            $key = 'hibp.login.' . $kind . '.' . $userId;
            if ($this->throttle->isClaimed($key)) {
                return;
            }
            $this->throttle->claim($key, self::LOGIN_CHECK_TTL);

            if ($this->lookup($password) === true) {
                $this->report('login', $kind, $userId, $channel, $username);
            }
        }, 'checking a password after login');
    }

    /**
     * Before a password is set (registration, change, reset).
     *
     * @return bool true when the password is breached and the mode is block
     */
    public function checkNewPassword(string $context, mixed $password, ?int $customerId, string $channel): bool
    {
        if (!$this->isEnabled() || $this->lookup($password) !== true) {
            return false;
        }
        $this->report($context, 'customer', $customerId, $channel);
        return $this->config->getBreachedPasswordMode() === Config::MODE_BLOCK;
    }

    public function isEnabled(): bool
    {
        return $this->config->getBreachedPasswordMode() !== Config::MODE_OFF;
    }

    /**
     * @return bool|null null when the lookup failed
     */
    public function lookup(mixed $password): ?bool
    {
        if (!is_string($password) || $password === '') {
            return null;
        }
        return $this->guard->run(function () use ($password): ?bool {
            $hash = strtoupper(sha1($password));
            $range = $this->range(substr($hash, 0, 5));
            return $range === null ? null : self::isListed($range, substr($hash, 5));
        }, 'looking up a password range');
    }

    public static function isListed(string $range, string $suffix): bool
    {
        $suffix = strtoupper($suffix);
        foreach (preg_split('/\R/', $range) ?: [] as $line) {
            [$candidate, $count] = array_pad(explode(':', trim($line), 2), 2, '0');
            if (strtoupper($candidate) === $suffix) {
                return (int) $count > 0;
            }
        }
        return false;
    }

    private function range(string $prefix): ?string
    {
        $cached = $this->cache->load(self::CACHE_PREFIX . $prefix);
        if (is_string($cached) && $cached !== '') {
            return $cached;
        }

        $client = $this->curlFactory->create();
        $client->setTimeout(self::TIMEOUT);
        $client->setOption(CURLOPT_CONNECTTIMEOUT, self::TIMEOUT);
        $client->addHeader('Add-Padding', 'true');
        $client->addHeader('User-Agent', 'samjuk-m2-security-account');
        $client->get(self::URL . $prefix);
        if ($client->getStatus() !== 200 || $client->getBody() === '') {
            return null;
        }

        $this->cache->save($client->getBody(), self::CACHE_PREFIX . $prefix, [], self::CACHE_TTL);
        return $client->getBody();
    }

    private function report(string $context, string $kind, ?int $userId, string $channel, ?string $username = null): void
    {
        $subject = $kind === 'admin' ? 'admin ' . ($username ?? $userId) : ($userId === null ? 'a new customer' : 'customer ' . $userId);
        $this->guard->run(fn () => $this->events->log(
            Severity::MEDIUM,
            'account.password.breached',
            sprintf('A password found in known data breaches was used by %s (%s via %s)', $subject, $context, $channel),
            $kind === 'admin' ? 'admin_user' : 'customer',
            $userId === null ? null : (string) $userId,
            ['context' => $context, 'kind' => $kind, 'user_id' => $userId, 'channel' => $channel, 'mode' => $this->config->getBreachedPasswordMode()]
        ), 'recording a breached password');
    }
}
