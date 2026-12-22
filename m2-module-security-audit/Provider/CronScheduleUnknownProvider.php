<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Provider;

use Magento\Framework\App\ResourceConnection;
use SamJUK\SecurityAudit\Api\SnapshotProviderInterface;

/**
 * job_code values in cron_schedule that no cron configuration defines. Core only schedules and
 * cleans up configured jobs, so such rows come from a removed module or were inserted by hand.
 */
class CronScheduleUnknownProvider implements SnapshotProviderInterface
{
    public const TYPE = 'cron_schedule_unknown';

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly CronJobsProvider $cronJobs
    ) {
    }

    public function getType(): string
    {
        return self::TYPE;
    }

    public function snapshot(array $entityIds = []): iterable
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->distinct()
            ->from($this->resource->getTableName('cron_schedule'), ['job_code'])
            ->order('job_code');
        if ($entityIds) {
            $select->where('job_code IN (?)', $entityIds);
        }
        $codes = array_diff($connection->fetchCol($select), $this->cronJobs->jobCodes());

        foreach ($codes as $code) {
            yield (string) $code => ['job_code' => (string) $code];
        }
    }

    public function describe(array $canonical): string
    {
        return sprintf("Cron schedule job code '%s' (not in cron config)", $canonical['job_code'] ?? '?');
    }
}
