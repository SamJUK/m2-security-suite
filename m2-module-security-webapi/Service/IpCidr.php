<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Service;

class IpCidr
{
    private const IPV4_MAPPED_PREFIX = "\0\0\0\0\0\0\0\0\0\0\xff\xff";

    /**
     * Canonical text form, with IPv4-mapped IPv6 (::ffff:a.b.c.d) collapsed to IPv4.
     */
    public function normaliseIp(string $ip): ?string
    {
        $binary = $this->toBinary($ip);
        return $binary === null ? null : (string) inet_ntop($binary);
    }

    /**
     * @return string|null canonical "address" or "network/bits", null when invalid
     */
    public function normaliseCidr(string $cidr): ?string
    {
        $parts = explode('/', trim($cidr), 2);
        $packed = @inet_pton($parts[0]);
        $binary = $this->toBinary($parts[0]);
        if ($packed === false || $binary === null) {
            return null;
        }

        if (!isset($parts[1])) {
            return (string) inet_ntop($binary);
        }
        if (!ctype_digit($parts[1])) {
            return null;
        }

        $bits = (int) $parts[1];
        if (strlen($packed) !== strlen($binary)) {
            if ($bits < 96) {
                return null;
            }
            $bits -= 96;
        }
        if ($bits > strlen($binary) * 8) {
            return null;
        }

        return inet_ntop($this->mask($binary, $bits)) . '/' . $bits;
    }

    public function matches(string $ip, string $cidr): bool
    {
        $address = $this->toBinary($ip);
        $parts = explode('/', $cidr, 2);
        $network = $this->toBinary($parts[0]);
        if ($address === null || $network === null || strlen($address) !== strlen($network)) {
            return false;
        }

        $bits = isset($parts[1]) ? (int) $parts[1] : strlen($network) * 8;
        return $this->mask($address, $bits) === $this->mask($network, $bits);
    }

    private function toBinary(string $ip): ?string
    {
        $binary = @inet_pton(trim($ip));
        if ($binary === false) {
            return null;
        }
        if (strlen($binary) === 16 && str_starts_with($binary, self::IPV4_MAPPED_PREFIX)) {
            return substr($binary, 12);
        }
        return $binary;
    }

    private function mask(string $binary, int $bits): string
    {
        $bits = max(0, min($bits, strlen($binary) * 8));
        $full = intdiv($bits, 8);
        $masked = substr($binary, 0, $full);
        if ($full < strlen($binary)) {
            $remainder = $bits % 8;
            $masked .= chr(ord($binary[$full]) & (0xFF << (8 - $remainder)) & 0xFF);
            $masked .= str_repeat("\0", strlen($binary) - $full - 1);
        }
        return $masked;
    }
}
