<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Service;

use SamJUK\SecurityBase\Model\Config as BaseConfig;
use SamJUK\SecurityBase\Model\CustomerEmail;
use SamJUK\SecurityBase\Model\IpAddress;

/**
 * Customer emails are personal data, so attempts store an HMAC of the address keyed with the
 * install secret. The address is normalised first (lowercase, "+tag" dropped, Gmail dots
 * removed) so an attacker cannot spread one account over many spellings.
 */
class Identity
{
    public const KIND_ADMIN = 'admin';
    public const KIND_CUSTOMER = 'customer';

    private ?string $secret = null;

    public function __construct(
        private readonly BaseConfig $baseConfig
    ) {
    }

    public function hash(string $kind, mixed $username): string
    {
        $this->secret ??= $this->baseConfig->getInstallSecret();
        return hash_hmac('sha256', $kind . ':' . self::normalise($kind, $username), $this->secret);
    }

    public static function normalise(string $kind, mixed $username): string
    {
        if ($kind === self::KIND_CUSTOMER) {
            return CustomerEmail::normalise($username);
        }

        return is_scalar($username) ? mb_substr(strtolower(trim((string) $username)), 0, 320) : '';
    }

    public static function emailDomain(mixed $email): ?string
    {
        return CustomerEmail::domain($email);
    }

    public static function adminUsername(mixed $username): string
    {
        return mb_substr(self::normalise(self::KIND_ADMIN, $username), 0, 255);
    }

    public static function ipPrefix(string $ip): string
    {
        return IpAddress::network($ip, IpAddress::isIpv6($ip) ? 48 : 24) ?? $ip;
    }
}
