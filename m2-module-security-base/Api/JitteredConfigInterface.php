<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Api;

/**
 * A module config whose numeric defaults are jittered per install when the admin has not set
 * a value. Listed by security:config:effective.
 */
interface JitteredConfigInterface
{
    /**
     * @return array<string, int|float> config path => documented default
     */
    public function getJitteredDefaults(): array;
}
