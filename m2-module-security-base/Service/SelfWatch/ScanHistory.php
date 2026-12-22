<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\SelfWatch;

use Magento\Framework\FlagManager;
use Psr\Log\LoggerInterface;

class ScanHistory
{
    private const PREFIX = 'samjuk_security_scan_';

    public function __construct(
        private readonly FlagManager $flags,
        private readonly LoggerInterface $logger
    ) {
    }

    public function read(string $job): array
    {
        $row = $this->flags->getFlagData(self::PREFIX . $job);
        return [
            'status' => in_array($row['status'] ?? null, ['complete', 'incomplete', 'failed'], true)
                ? $row['status'] : 'waiting',
            'last_success' => is_int($row['last_success'] ?? null) ? $row['last_success'] : null,
        ];
    }

    /** Return false from a scan that completed only partially. */
    public function run(string $job, callable $scan): void
    {
        $status = 'failed';
        try {
            $status = $scan() === false ? 'incomplete' : 'complete';
        } finally {
            try {
                $this->flags->saveFlag(self::PREFIX . $job, [
                    'status' => $status,
                    'last_success' => $status === 'complete' ? time() : $this->read($job)['last_success'],
                ]);
            } catch (\Throwable) {
                $this->logger->warning('Security Suite could not save scan history for ' . $job);
            }
        }
    }
}
