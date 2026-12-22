<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Cron;

use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityCsp\Model\Config;
use SamJUK\SecurityCsp\Service\PageScanner;

class PageScan
{
    public function __construct(
        private readonly Config $config,
        private readonly PageScanner $scanner,
        private readonly LoggerInterface $logger,
        private readonly ScanHistory $history
    ) {
    }

    public function execute(): void
    {
        if (!$this->config->isPageScanEnabled()) {
            return;
        }
        try {
            $this->history->run('pages', function (): bool {
                $results = $this->scanner->scan();
                return $results && !in_array('failed', array_column($results, 'status'), true);
            });
        } catch (\Throwable $e) {
            $this->logger->error('[SecurityCsp] Payment page scan failed: ' . $e->getMessage());
        }
    }
}
