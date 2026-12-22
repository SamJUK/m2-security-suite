<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Cron;

use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;
use SamJUK\SecurityIntegrity\Service\Scanner;

class Scan
{
    public function __construct(
        private readonly Scanner $scanner,
        private readonly ScanHistory $history
    ) {
    }

    public function execute(): void
    {
        $this->history->run('integrity', function (): bool {
            $result = $this->scanner->scan();
            return $result['manifest']['baseline'] && !$result['manifest']['unreadable'] && $result['packages_complete'];
        });
    }
}
