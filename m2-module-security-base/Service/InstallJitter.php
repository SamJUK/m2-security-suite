<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service;

use Magento\Framework\App\Config\ScopeConfigInterface;
use SamJUK\SecurityBase\Model\Config;

/**
 * Per-install spread around numeric defaults, so no two stores share a threshold an attacker
 * can tune against. Each key gets a fixed factor from HMAC(seed, key); the seed is stored at
 * install and falls back to one derived from the install secret.
 */
class InstallJitter
{
    public const XML_PATH_SEED = 'samjuk_security/general/jitter_seed';
    public const DEFAULT_SPREAD = 0.2;

    private ?string $seed = null;

    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly Config $config
    ) {
    }

    public function jitter(string $key, int|float $default, float $spread = self::DEFAULT_SPREAD): int|float
    {
        $spread = max(0.0, min(0.9, $spread));
        $low = $default * (1 - $spread);
        $high = $default * (1 + $spread);
        $value = $default * $this->factor($key, $spread);

        if (is_int($default)) {
            $low = (int) ceil($low);
            $high = (int) floor($high);
            return $low > $high ? $default : max($low, min($high, (int) round($value)));
        }
        return max($low, min($high, round($value, 2)));
    }

    public function factor(string $key, float $spread = self::DEFAULT_SPREAD): float
    {
        $unit = hexdec(substr(hash_hmac('sha256', $key, $this->getSeed()), 0, 8)) / 0xffffffff;
        return 1 + $spread * (2 * $unit - 1);
    }

    public function getSeed(): string
    {
        if ($this->seed === null) {
            $stored = strtolower(trim((string) $this->scopeConfig->getValue(self::XML_PATH_SEED)));
            $this->seed = preg_match('/^[0-9a-f]{16}$/', $stored)
                ? $stored
                : self::deriveSeed($this->config->getInstallSecret());
        }
        return $this->seed;
    }

    public static function deriveSeed(string $installSecret): string
    {
        return substr(hash_hmac('sha256', 'samjuk_security/jitter_seed', $installSecret), 0, 16);
    }
}
