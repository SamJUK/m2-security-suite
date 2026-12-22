<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Service;

use SamJUK\SecurityBase\Model\Config as BaseConfig;

/**
 * Keyed, so an attacker with SQL write but no file read cannot rewrite a snapshot row to match
 * the change they just made.
 */
class StateHasher
{
    public function __construct(
        private readonly BaseConfig $baseConfig
    ) {
    }

    public function hash(?array $canonical): ?string
    {
        if ($canonical === null) {
            return null;
        }
        return hash_hmac('sha256', Canonical::encode($canonical), $this->baseConfig->getInstallSecret());
    }
}
