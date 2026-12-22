<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Setup\Patch\Data;

use Magento\Framework\Setup\Patch\DataPatchInterface;
use SamJUK\SecurityAudit\Console\Command\BaselineCommand;
use SamJUK\SecurityAudit\Service\Auditor;
use SamJUK\SecurityBase\Service\SecurityEventService;

/**
 * Baseline for the types added after EstablishBaseline had already run on existing installs.
 * Runs after the retired modules' cron rows are gone, so they are not baselined as unknown.
 */
class EstablishContentBaseline implements DataPatchInterface
{
    private const TYPES = [
        'cms_block', 'cms_page', 'layout_update', 'widget_instance', 'email_template',
        'cron_jobs', 'cron_schedule_unknown', 'module_state',
    ];

    public function __construct(
        private readonly Auditor $auditor,
        private readonly SecurityEventService $events
    ) {
    }

    public function apply(): self
    {
        $counts = [];
        foreach (self::TYPES as $type) {
            $counts += $this->auditor->baseline($type);
        }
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
        return [EstablishBaseline::class, DropRetiredContentTables::class];
    }

    public function getAliases(): array
    {
        return [];
    }
}
