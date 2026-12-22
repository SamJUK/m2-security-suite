<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model;

class IpAddress
{
    private const RESERVED_RANGES = [
        '0.0.0.0/8',
        '10.0.0.0/8',
        '100.64.0.0/10',
        '127.0.0.0/8',
        '169.254.0.0/16',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '::/128',
        '::1/128',
        'fc00::/7',
        'fe80::/10',
    ];

    private const MAPPED_V4_PREFIX = "\0\0\0\0\0\0\0\0\0\0\xff\xff";

    /**
     * Lowercase, compressed form; IPv4-mapped IPv6 collapses to IPv4. Null when not an IP.
     */
    public static function canonicalise(?string $ip): ?string
    {
        $binary = self::toBinary($ip);
        return $binary === null ? null : strtolower((string) inet_ntop($binary));
    }

    public static function toBinary(?string $ip): ?string
    {
        if ($ip === null) {
            return null;
        }

        $ip = self::stripPort(trim($ip));
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }

        $binary = inet_pton($ip);
        if ($binary === false) {
            return null;
        }

        if (strlen($binary) === 16 && str_starts_with($binary, self::MAPPED_V4_PREFIX)) {
            return substr($binary, 12);
        }

        return $binary;
    }

    public static function isIpv6(string $ip): bool
    {
        $binary = self::toBinary($ip);
        return $binary !== null && strlen($binary) === 16;
    }

    /**
     * Canonical "ip/prefix" for a CIDR, or a canonical IP for a bare address. Null when invalid.
     */
    public static function canonicaliseCidr(string $value): ?string
    {
        $value = trim($value);
        if (!str_contains($value, '/')) {
            return self::canonicalise($value);
        }

        [$network, $bits] = explode('/', $value, 2);
        $binary = self::toBinary($network);
        if ($binary === null || !ctype_digit($bits)) {
            return null;
        }

        $max = strlen($binary) * 8;
        $prefix = (int) $bits;
        if (str_contains($network, ':') && strlen($binary) === 4) {
            $prefix -= 96;
        }
        if ($prefix < 0 || $prefix > $max) {
            return null;
        }

        return strtolower((string) inet_ntop(self::applyMask($binary, $prefix))) . '/' . $prefix;
    }

    public static function isCidr(string $value): bool
    {
        return str_contains($value, '/') && self::canonicaliseCidr($value) !== null;
    }

    public static function inCidr(string $ip, string $cidr): bool
    {
        $canonical = self::canonicaliseCidr($cidr);
        $ipBinary = self::toBinary($ip);
        if ($canonical === null || $ipBinary === null) {
            return false;
        }

        [$network, $prefix] = array_pad(explode('/', $canonical, 2), 2, null);
        $networkBinary = self::toBinary($network);
        if ($networkBinary === null || strlen($networkBinary) !== strlen($ipBinary)) {
            return false;
        }

        $prefix = $prefix === null ? strlen($ipBinary) * 8 : (int) $prefix;
        return self::applyMask($ipBinary, $prefix) === $networkBinary;
    }

    /**
     * @param string[] $cidrs
     */
    public static function inAnyCidr(string $ip, array $cidrs): bool
    {
        foreach ($cidrs as $cidr) {
            if (self::inCidr($ip, $cidr)) {
                return true;
            }
        }
        return false;
    }

    public static function isPrivateOrReserved(string $ip): bool
    {
        return self::toBinary($ip) === null || self::inAnyCidr($ip, self::RESERVED_RANGES);
    }

    /**
     * Network of the given prefix length containing the IP, as "network/prefix".
     */
    public static function network(string $ip, int $prefix): ?string
    {
        $binary = self::toBinary($ip);
        if ($binary === null || $prefix < 0 || $prefix > strlen($binary) * 8) {
            return null;
        }
        return strtolower((string) inet_ntop(self::applyMask($binary, $prefix))) . '/' . $prefix;
    }

    /**
     * Split a textarea of IPs/CIDRs (newline, comma or space separated) into canonical entries.
     *
     * @return string[]
     */
    public static function parseList(?string $text): array
    {
        $entries = [];
        foreach (preg_split('/[\s,]+/', (string) $text, -1, PREG_SPLIT_NO_EMPTY) as $item) {
            $canonical = self::canonicaliseCidr($item);
            if ($canonical !== null) {
                $entries[$canonical] = $canonical;
            }
        }
        return array_values($entries);
    }

    private static function applyMask(string $binary, int $prefix): string
    {
        $bytes = intdiv($prefix, 8);
        $remainder = $prefix % 8;
        $masked = substr($binary, 0, $bytes);

        if ($remainder > 0) {
            $masked .= chr(ord($binary[$bytes]) & ((0xFF << (8 - $remainder)) & 0xFF));
            $bytes++;
        }

        return $masked . str_repeat("\0", strlen($binary) - $bytes);
    }

    private static function stripPort(string $ip): string
    {
        if (preg_match('/^\[([0-9a-fA-F:.]+)\](?::\d+)?$/', $ip, $m)) {
            return $m[1];
        }
        if (preg_match('/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/', $ip, $m)) {
            return $m[1];
        }
        return $ip;
    }
}
