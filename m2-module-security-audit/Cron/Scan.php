<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Cron;

use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;
use SamJUK\SecurityAudit\Service\Auditor;

class Scan
{
    public function __construct(
        private readonly Auditor $auditor,
        private readonly ScanHistory $history
    ) {
    }

    public function execute(): void
    {
        $this->history->run('audit', fn () => $this->auditor->scan());
    }
}
