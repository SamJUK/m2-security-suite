<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Setup\Patch\Data;

use Magento\Framework\Setup\Patch\DataPatchInterface;
use SamJUK\SecurityAudit\Console\Command\BaselineCommand;
use SamJUK\SecurityAudit\Service\Auditor;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityBase\Setup\Patch\Data\DeleteRetiredSuiteSettings;
use SamJUK\SecurityBase\Setup\Patch\Data\GenerateInstallSecret;

/**
 * Snapshot every provider once so the first scan compares against something, instead of
 * reporting every existing admin, role and integration as injected.
 */
class EstablishBaseline implements DataPatchInterface
{
    public function __construct(
        private readonly Auditor $auditor,
        private readonly SecurityEventService $events
    ) {
    }

    public function apply(): self
    {
        $counts = $this->auditor->baseline();
        $this->events->info(
            'audit.baseline.established',
            Auditor::MODULE,
            'Audit baseline established: ' . BaselineCommand::formatCounts($counts),
            null,
            null,
            ['counts' => $counts]
        );
        return $this;
    }

    public static function getDependencies(): array
    {
        return [GenerateInstallSecret::class, DeleteRetiredSuiteSettings::class];
    }

    public function getAliases(): array
    {
        return [];
    }
}
