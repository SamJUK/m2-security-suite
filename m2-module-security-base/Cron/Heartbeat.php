<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Cron;

use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Service\SelfWatch\Heartbeat as HeartbeatService;

class Heartbeat
{
    public function __construct(
        private readonly HeartbeatService $heartbeat,
        private readonly LoggerInterface $logger
    ) {
    }

    public function execute(): void
    {
        try {
            $this->heartbeat->beat();
        } catch (\Throwable $e) {
            $this->logger->warning('[SecurityBase] Heartbeat POST failed: ' . $e->getMessage());
        }
    }
}
