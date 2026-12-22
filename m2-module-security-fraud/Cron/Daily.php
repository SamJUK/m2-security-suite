<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Cron;

use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;
use SamJUK\SecurityFraud\Model\Config;
use SamJUK\SecurityFraud\Model\ResourceModel\Attempt;
use SamJUK\SecurityFraud\Service\Baseline;

class Daily
{
    public function __construct(
        private readonly Attempt $attempts,
        private readonly Baseline $baseline,
        private readonly Config $config,
        private readonly ScanHistory $history
    ) {
    }

    public function execute(): void
    {
        $this->history->run('fraud', $this->process(...));
    }

    private function process(): void
    {
        $now = time();
        $this->attempts->deleteOlderThan($now - $this->config->getRetentionDays() * 86400);
        $this->baseline->refresh($now);
    }
}
