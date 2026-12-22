<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Fake;

use SamJUK\SecurityBase\Service\InstallJitter;

/**
 * Returns documented defaults unchanged, so detector tests can assert exact thresholds.
 */
class NoJitter extends InstallJitter
{
    public function __construct()
    {
    }

    public function jitter(string $key, int|float $default, float $spread = self::DEFAULT_SPREAD): int|float
    {
        return $default;
    }
}
