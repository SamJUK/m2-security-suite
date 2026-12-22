<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;
use SamJUK\SecurityBase\Api\JitteredConfigInterface;
use SamJUK\SecurityBase\Service\InstallJitter;

class Config implements JitteredConfigInterface
{
    public const MODE_OFF = 'off';
    public const MODE_LOG = 'log';
    public const MODE_BLOCK = 'block';

    private const PREFIX = 'samjuk_security_fraud/';

    /**
     * Keyed rules: event type => [threshold, window seconds, can block]. Config lives at
     * samjuk_security_fraud/<group>/<name>_mode|_threshold|_window, from "fraud.<group>.<name>".
     */
    public const RULES = [
        'fraud.cardtest.ip' => [5, 900, true],
        'fraud.cardtest.email' => [5, 3600, true],
        'fraud.cardtest.quote' => [3, 3600, true],
        'fraud.velocity.ip' => [15, 3600, true],
        'fraud.velocity.emails' => [5, 3600, true],
        'fraud.payment_info.velocity' => [10, 600, false],
        'fraud.coupon.guessing' => [10, 3600, true],
    ];

    private const JITTERED = [
        'cardtest/global_floor' => 20,
        'cardtest/global_multiplier' => 5,
        'cardtest/ratio_min_attempts' => 10,
        'cardtest/ratio_percent' => 70,
        'cardtest/ratio_window' => 900,
    ];

    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly InstallJitter $jitter
    ) {
    }

    public function getJitteredDefaults(): array
    {
        $defaults = [];
        foreach ($this->jitteredPaths() as $path => $default) {
            $defaults[self::PREFIX . $path] = $default;
        }
        return $defaults;
    }

    /**
     * @return array{mode: string, threshold: int, window: int}
     */
    public function rule(string $eventType): array
    {
        $canBlock = self::RULES[$eventType][2];
        [, $group, $name] = explode('.', $eventType, 3);
        $path = $group . '/' . $name . '_';

        return [
            'mode' => $canBlock ? $this->mode($path . 'mode') : $this->logMode($path . 'mode'),
            'threshold' => $this->jittered($path . 'threshold'),
            'window' => $this->jittered($path . 'window', 60),
        ];
    }

    public function getRetentionDays(): int
    {
        return $this->int('general/retention_days', 90, 7);
    }

    public function getBlockTtl(): int
    {
        return $this->int('general/block_ttl', 3600, 60);
    }

    public function isDeactivateQuoteOnBlock(): bool
    {
        return $this->scopeConfig->isSetFlag(self::PREFIX . 'general/deactivate_quote');
    }

    public function getGlobalMode(): string
    {
        return $this->logMode('cardtest/global_mode');
    }

    public function getGlobalFloor(): int
    {
        return $this->jittered('cardtest/global_floor');
    }

    public function getGlobalMultiplier(): int
    {
        return $this->jittered('cardtest/global_multiplier');
    }

    public function getRatioMode(): string
    {
        return $this->logMode('cardtest/ratio_mode');
    }

    public function getRatioMinAttempts(): int
    {
        return $this->jittered('cardtest/ratio_min_attempts', 2);
    }

    public function getRatioPercent(): int
    {
        return min(99, $this->jittered('cardtest/ratio_percent'));
    }

    public function getRatioWindow(): int
    {
        return $this->jittered('cardtest/ratio_window', 60);
    }

    public function isHoldFlaggedOrders(): bool
    {
        return $this->scopeConfig->isSetFlag(self::PREFIX . 'hold/enabled');
    }

    public function getHoldLookback(): int
    {
        return $this->int('hold/lookback', 3600, 60);
    }

    public function getSignaturesMode(): string
    {
        return $this->mode('signatures/mode');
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
        $default = $this->jitteredPaths()[$path];
        return $this->int($path, (int) $this->jitter->jitter(self::PREFIX . $path, $default), $min);
    }

    /**
     * @return array<string, int>
     */
    private function jitteredPaths(): array
    {
        $paths = self::JITTERED;
        foreach (self::RULES as $eventType => [$threshold, $window]) {
            [, $group, $name] = explode('.', $eventType, 3);
            $paths[$group . '/' . $name . '_threshold'] = $threshold;
            $paths[$group . '/' . $name . '_window'] = $window;
        }
        return $paths;
    }
}
