<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Cron;

use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;
use SamJUK\SecurityCsp\Service\ModeGuard as Guard;

class ModeGuard
{
    public function __construct(
        private readonly \SamJUK\SecurityCsp\Model\Config $config,
        private readonly Guard $guard,
        private readonly ScanHistory $history
    ) {
    }

    public function execute(): void
    {
        if ($this->config->isGuardEnabled()) {
            $this->history->run('guard', fn () => $this->guard->check());
        }
    }
}
