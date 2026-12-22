<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;
use SamJUK\SecurityBase\Api\JitteredConfigInterface;
use SamJUK\SecurityBase\Model\IpAddress;
use SamJUK\SecurityBase\Service\InstallJitter;

class Config implements JitteredConfigInterface
{
    public const MODE_OFF = 'off';
    public const MODE_LOG = 'log';
    public const MODE_BLOCK = 'block';

    private const PREFIX = 'samjuk_security_account/';

    private const JITTERED = [
        'brute_force/admin_ip_threshold' => 10,
        'brute_force/customer_ip_threshold' => 20,
        'brute_force/ip_window' => 300,
        'brute_force/user_threshold' => 10,
        'brute_force/user_window' => 900,
        'stuffing/ip_threshold' => 10,
        'stuffing/ip_window' => 300,
        'stuffing/global_floor' => 50,
        'stuffing/global_multiplier' => 5,
        'takeover/threshold' => 5,
        'takeover/window' => 900,
        'password_reset/ip_threshold' => 5,
        'password_reset/email_threshold' => 5,
        'password_reset/window' => 900,
        'registration/ip_threshold' => 5,
        'registration/domain_threshold' => 30,
        'registration/window' => 3600,
    ];

    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly InstallJitter $jitter
    ) {
    }

    public function getJitteredDefaults(): array
    {
        $defaults = [];
        foreach (self::JITTERED as $path => $default) {
            $defaults[self::PREFIX . $path] = $default;
        }
        return $defaults;
    }

    public function getRetentionDays(): int
    {
        return max(30, $this->int('general/retention_days', 30));
    }

    public function getBlockTtl(): int
    {
        return $this->int('general/block_ttl', 3600, 60);
    }

    public function getBruteForceIpMode(): string
    {
        return $this->mode('brute_force/ip_mode');
    }

    public function getBruteForceIpThreshold(string $kind): int
    {
        return $kind === 'admin'
            ? $this->jittered('brute_force/admin_ip_threshold')
            : $this->jittered('brute_force/customer_ip_threshold');
    }

    public function getBruteForceIpWindow(): int
    {
        return $this->jittered('brute_force/ip_window', 60);
    }

    public function getBruteForceUserMode(): string
    {
        return $this->logMode('brute_force/user_mode');
    }

    public function getBruteForceUserThreshold(): int
    {
        return $this->jittered('brute_force/user_threshold');
    }

    public function getBruteForceUserWindow(): int
    {
        return $this->jittered('brute_force/user_window', 60);
    }

    public function getLockedMode(): string
    {
        return $this->logMode('brute_force/locked_mode');
    }

    public function getStuffingIpMode(): string
    {
        return $this->mode('stuffing/ip_mode');
    }

    public function getStuffingIpThreshold(): int
    {
        return $this->jittered('stuffing/ip_threshold', 2);
    }

    public function getStuffingIpWindow(): int
    {
        return $this->jittered('stuffing/ip_window', 60);
    }

    public function getGlobalSpikeMode(): string
    {
        return $this->logMode('stuffing/global_mode');
    }

    public function getGlobalSpikeFloor(): int
    {
        return $this->jittered('stuffing/global_floor');
    }

    public function getGlobalSpikeMultiplier(): int
    {
        return $this->jittered('stuffing/global_multiplier');
    }

    public function getTakeoverMode(): string
    {
        return $this->logMode('takeover/mode');
    }

    public function getTakeoverThreshold(): int
    {
        return $this->jittered('takeover/threshold');
    }

    public function getTakeoverWindow(): int
    {
        return $this->jittered('takeover/window', 60);
    }

    public function getAdminNewIpMode(): string
    {
        return $this->logMode('admin_login/new_ip_mode');
    }

    public function getGeoIpDatabase(): string
    {
        return $this->string('admin_login/geoip_database');
    }

    public function getBreachedPasswordMode(): string
    {
        return $this->mode('breached_password/mode', self::MODE_OFF);
    }

    public function getAdminAllowlistMode(): string
    {
        return $this->mode('admin_allowlist/mode');
    }

    /**
     * @return string[] canonical IPs and CIDRs
     */
    public function getAdminAllowlist(): array
    {
        return IpAddress::parseList($this->string('admin_allowlist/ips'));
    }

    /**
     * @return array{mode: string, ip_threshold: int, key_threshold: int, window: int}
     */
    public function getVelocity(string $action): array
    {
        $group = $action === 'reset' ? 'password_reset/' : 'registration/';
        return [
            'mode' => $this->mode($group . 'mode'),
            'ip_threshold' => $this->jittered($group . 'ip_threshold'),
            'key_threshold' => $this->jittered($group . ($action === 'reset' ? 'email_threshold' : 'domain_threshold')),
            'window' => $this->jittered($group . 'window', 60),
        ];
    }

    public function mode(string $path, string $default = self::MODE_LOG): string
    {
        $value = (string) $this->scopeConfig->getValue(self::PREFIX . $path);
        return in_array($value, [self::MODE_OFF, self::MODE_LOG, self::MODE_BLOCK], true) ? $value : $default;
    }

    public function logMode(string $path): string
    {
        return $this->mode($path) === self::MODE_OFF ? self::MODE_OFF : self::MODE_LOG;
    }

    public function int(string $path, int $default, int $min = 1): int
    {
        $value = $this->scopeConfig->getValue(self::PREFIX . $path);
        return max($min, is_numeric($value) ? (int) $value : $default);
    }

    private function jittered(string $path, int $min = 1): int
    {
        return $this->int($path, (int) $this->jitter->jitter(self::PREFIX . $path, self::JITTERED[$path]), $min);
    }

    public function string(string $path): string
    {
        return trim((string) $this->scopeConfig->getValue(self::PREFIX . $path));
    }
}
