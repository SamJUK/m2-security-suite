<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Cron;

use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Service\Alert\Dispatcher;

class AlertDispatch
{
    public function __construct(
        private readonly Dispatcher $dispatcher,
        private readonly LoggerInterface $logger
    ) {
    }

    public function execute(): void
    {
        $stats = $this->dispatcher->run();
        if ($stats['sent'] + $stats['retry'] + $stats['failed'] + $stats['digests'] > 0) {
            $this->logger->info('[SecurityBase] Alert dispatch: ' . json_encode($stats));
        }
    }
}
