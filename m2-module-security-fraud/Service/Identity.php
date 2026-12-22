<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Service;

use SamJUK\SecurityBase\Model\Config as BaseConfig;
use SamJUK\SecurityBase\Model\CustomerEmail;
use SamJUK\SecurityBase\Model\IpAddress;

/**
 * Emails are stored as an HMAC keyed with the install secret. Normalisation and the
 * "customer:" prefix match the account module, so the same address hashes the same in both.
 */
class Identity
{
    private ?string $secret = null;

    public function __construct(
        private readonly BaseConfig $baseConfig
    ) {
    }

    public function emailHash(mixed $email): ?string
    {
        $normalised = self::normaliseEmail($email);
        return $normalised === '' ? null : $this->hmac('customer:' . $normalised);
    }

    public function hmac(string $value): string
    {
        $this->secret ??= $this->baseConfig->getInstallSecret();
        return hash_hmac('sha256', $value, $this->secret);
    }

    public static function normaliseEmail(mixed $email): string
    {
        return CustomerEmail::normalise($email);
    }

    public static function emailDomain(mixed $email): ?string
    {
        return CustomerEmail::domain($email);
    }

    public static function ipPrefix(string $ip): string
    {
        return IpAddress::network($ip, IpAddress::isIpv6($ip) ? 48 : 24) ?? $ip;
    }
}
