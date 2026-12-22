<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Cron;

use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;
use SamJUK\SecurityBase\Service\SelfWatch\ModuleStateWatch as ModuleStateWatchService;

class ModuleStateWatch
{
    public function __construct(
        private readonly ModuleStateWatchService $watch,
        private readonly ScanHistory $history
    ) {
    }

    public function execute(): void
    {
        $this->history->run('modules', fn () => $this->watch->check());
    }
}
