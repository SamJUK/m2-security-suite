<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Cron;

use SamJUK\SecurityCsp\Model\Config;
use SamJUK\SecurityCsp\Model\ResourceModel\Origin;
use SamJUK\SecurityCsp\Model\ResourceModel\PageBaseline;
use SamJUK\SecurityCsp\Model\ResourceModel\Script;

/**
 * Sampled reports go after the retention period, origins once quiet longer than both the
 * retention and the new-origin window. Removed inventory items are kept a year as evidence.
 */
class Housekeeping
{
    private const REMOVED_ITEM_DAYS = 365;

    public function __construct(
        private readonly Config $config,
        private readonly Origin $origins,
        private readonly PageBaseline $baseline,
        private readonly Script $scripts
    ) {
    }

    public function execute(): void
    {
        $retention = $this->config->getRetentionDays();
        $this->origins->purge($retention, max($retention, $this->config->getNewOriginDays()));
        $this->baseline->purgeRemoved(self::REMOVED_ITEM_DAYS);
        $this->scripts->purgeRemoved(self::REMOVED_ITEM_DAYS);
    }
}
