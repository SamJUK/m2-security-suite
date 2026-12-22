<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Setup\Patch\Data;

use Magento\Framework\Setup\Patch\DataPatchInterface;
use SamJUK\SecurityBase\Setup\Patch\Data\GenerateInstallSecret;
use SamJUK\SecurityIntegrity\Service\Manifest;

/**
 * First baseline, so the daily scan has something to compare with from day one. Later
 * deploys rebaseline with security:integrity:baseline; this patch never runs again.
 */
class EstablishManifest implements DataPatchInterface
{
    public function __construct(
        private readonly Manifest $manifest
    ) {
    }

    public function apply(): self
    {
        $this->manifest->baseline(null, 'setup:upgrade');
        return $this;
    }

    public static function getDependencies(): array
    {
        return [GenerateInstallSecret::class];
    }

    public function getAliases(): array
    {
        return [];
    }
}
