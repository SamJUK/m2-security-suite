<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Cron;

use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Api\BlocklistRepositoryInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\ResourceModel\AlertQueue;
use SamJUK\SecurityBase\Model\ResourceModel\SecurityEvent as SecurityEventResource;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;

/**
 * Events whose severity is outside the enum are purged on the INFO schedule.
 * A retention of 0 days keeps that severity forever.
 */
class RetentionCleanup
{
    private const UNKNOWN = 'UNKNOWN';
    private const ALERT_QUEUE_DAYS = 30;

    public function __construct(
        private readonly SecurityEventResource $eventResource,
        private readonly BlocklistRepositoryInterface $blocklistRepository,
        private readonly Config $config,
        private readonly LoggerInterface $logger,
        private readonly AlertQueue $alertQueue,
        private readonly SecurityEventService $eventService,
        private readonly ScanHistory $history
    ) {
    }

    public function execute(): void
    {
        $this->history->run('retention', $this->clean(...));
    }

    public function clean(): void
    {
        $totalDeleted = 0;
        $deletedBySeverity = [];
        foreach ($this->getRetentionPlan() as $severity => $days) {
            if ($days < 1) {
                continue;
            }

            $deleted = $severity === self::UNKNOWN
                ? $this->eventResource->deleteExpiredUnknownSeverityEvents($days)
                : $this->eventResource->deleteExpiredEvents($severity, $days);
            if ($deleted > 0) {
                $this->logger->info(sprintf(
                    '[SecurityBase] Deleted %d %s events older than %d days',
                    $deleted,
                    $severity,
                    $days
                ));
            }
            $totalDeleted += $deleted;
            if ($deleted > 0) {
                $deletedBySeverity[$severity] = $deleted;
            }
        }

        if ($totalDeleted > 0) {
            $this->eventService->info(
                'events.retention.pruned',
                'base',
                sprintf('Retention deleted %d events', $totalDeleted),
                null,
                null,
                ['deleted' => $deletedBySeverity, 'retention_days' => $this->getRetentionPlan()]
            );
        }

        $expiredBlocklist = $this->blocklistRepository->deleteExpiredEntries();
        $purgedAlerts = $this->alertQueue->purgeFinishedBefore(
            gmdate('Y-m-d H:i:s', time() - self::ALERT_QUEUE_DAYS * 86400)
        );
        $this->logger->info(sprintf(
            '[SecurityBase] Retention cleanup complete. Events deleted: %d, blocklist entries deleted: %d, alert queue rows purged: %d',
            $totalDeleted,
            $expiredBlocklist,
            $purgedAlerts
        ));
    }

    /**
     * @return array<string, array{days: int, count: int|null}> count is null when retention is disabled
     */
    public function preview(): array
    {
        $preview = [];
        foreach ($this->getRetentionPlan() as $severity => $days) {
            $count = null;
            if ($days >= 1) {
                $count = $severity === self::UNKNOWN
                    ? $this->eventResource->countExpiredUnknownSeverityEvents($days)
                    : $this->eventResource->countExpiredEvents($severity, $days);
            }
            $preview[$severity] = ['days' => $days, 'count' => $count];
        }

        return $preview;
    }

    /**
     * @return array<string, int>
     */
    private function getRetentionPlan(): array
    {
        $plan = [];
        foreach (Severity::getAll() as $severity) {
            $plan[$severity] = $this->config->getRetentionDays($severity);
        }
        $plan[self::UNKNOWN] = $plan[Severity::INFO];

        return $plan;
    }
}
