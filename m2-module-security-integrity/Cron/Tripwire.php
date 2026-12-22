<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Cron;

use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;
use SamJUK\SecurityIntegrity\Model\Config;
use SamJUK\SecurityIntegrity\Service\Tripwire as TripwireService;

class Tripwire
{
    public function __construct(
        private readonly Config $config,
        private readonly TripwireService $tripwire,
        private readonly ScanHistory $history
    ) {
    }

    public function execute(): void
    {
        if ($this->config->getTripwireMode() !== Config::MODE_OFF) {
            $this->history->run('tripwire', function (): bool {
                $result = $this->tripwire->run();
                return !$result['timed_out'] && !$result['unreadable'];
            });
        }
    }
}
