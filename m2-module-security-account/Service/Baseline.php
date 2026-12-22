<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Service;

use Magento\Framework\FlagManager;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt;

/**
 * Average failed logins per 5-minute window over the last 7 days, refreshed daily by cron.
 */
class Baseline
{
    public const FLAG = 'samjuk_security_account_baseline';
    private const DAYS = 7;
    private const WINDOWS_PER_DAY = 288;

    public function __construct(
        private readonly FlagManager $flags,
        private readonly Attempt $attempts
    ) {
    }

    public function refresh(int $now): float
    {
        $failures = $this->attempts->count(
            ['action' => Attempt::ACTION_LOGIN, 'outcome' => Attempt::FAILED],
            $now - self::DAYS * 86400
        );
        $average = round($failures / (self::DAYS * self::WINDOWS_PER_DAY), 2);
        $this->flags->saveFlag(self::FLAG, ['per_5min' => $average, 'computed_at' => $now]);

        return $average;
    }

    public function perFiveMinutes(): float
    {
        $data = $this->flags->getFlagData(self::FLAG);
        return is_array($data) ? (float) ($data['per_5min'] ?? 0) : 0.0;
    }

    public static function spikeThreshold(float $perFiveMinutes, int $floor, int $multiplier): int
    {
        return max($floor, (int) ceil($perFiveMinutes * $multiplier));
    }
}
