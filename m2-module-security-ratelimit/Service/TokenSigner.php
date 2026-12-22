<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Service;

use SamJUK\SecurityBase\Model\Config as BaseConfig;

/**
 * Signs the JS token cookie: "<unix time>.<hmac>" bound to the client IP. The key and the cookie
 * name are derived from the base install secret, so both differ per install.
 */
class TokenSigner
{
    public const TOKEN_TTL_SECONDS = 86400;

    private ?string $key = null;

    public function __construct(
        private readonly BaseConfig $baseConfig
    ) {
    }

    public function issue(string $ip): string
    {
        $ts = time();
        return $ts . '.' . $this->sign($ts, $ip);
    }

    public function verify(?string $token, string $ip): bool
    {
        if ($token === null || !preg_match('~^(\d{1,12})\.([0-9a-f]{64})$~', $token, $parts)) {
            return false;
        }
        $ts = (int) $parts[1];
        if (abs(time() - $ts) > self::TOKEN_TTL_SECONDS) {
            return false;
        }
        return hash_equals($this->sign($ts, $ip), $parts[2]);
    }

    public function cookieName(): string
    {
        return 'c' . substr(hash_hmac('sha256', 'samjuk-ratelimit-cookie-v1', $this->baseConfig->getInstallSecret()), 0, 9);
    }

    private function sign(int $ts, string $ip): string
    {
        $this->key ??= hash_hmac('sha256', 'samjuk-ratelimit-token-v1', $this->baseConfig->getInstallSecret(), true);
        return hash_hmac('sha256', $ts . '|' . $ip, $this->key);
    }
}
