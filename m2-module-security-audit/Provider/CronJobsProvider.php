<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Provider;

use Magento\Cron\Model\Config\Converter\Db as DbConverter;
use Magento\Cron\Model\ConfigInterface;
use Magento\Framework\App\ResourceConnection;
use SamJUK\SecurityAudit\Api\SnapshotProviderInterface;

/**
 * Every job cron will run, keyed "group/job_code": crontab.xml from every module merged with
 * crontab/<group>/jobs/<job>/... config. Core reads the config part through the config cache,
 * so an injected job only runs after the next cache clean. The default-scope rows are re-read
 * here through core's own converter, so the job shows up at once and a save through Magento can
 * be captured before the cache is cleaned.
 */
class CronJobsProvider implements SnapshotProviderInterface
{
    public const TYPE = 'cron_jobs';
    private const DB_JOB_PATH = '~^crontab/([^/]+)/jobs/([^/]+)/~';

    public function __construct(
        private readonly ConfigInterface $cronConfig,
        private readonly DbConverter $converter,
        private readonly ResourceConnection $resource
    ) {
    }

    public function getType(): string
    {
        return self::TYPE;
    }

    public static function entityIdForPath(string $path): ?string
    {
        return preg_match(self::DB_JOB_PATH, $path, $match) ? $match[1] . '/' . $match[2] : null;
    }

    public function snapshot(array $entityIds = []): iterable
    {
        $jobs = $this->jobs();
        if ($entityIds) {
            $jobs = array_intersect_key($jobs, array_flip($entityIds));
        }
        ksort($jobs, SORT_STRING);
        yield from $jobs;
    }

    public function describe(array $canonical): string
    {
        return sprintf("Cron job '%s' (group %s)", $canonical['job_code'] ?? '?', $canonical['group'] ?? '?');
    }

    /**
     * @return string[]
     */
    public function jobCodes(): array
    {
        return array_values(array_unique(array_column($this->jobs(), 'job_code')));
    }

    /**
     * @return array<string, array> "group/job_code" => canonical
     */
    private function jobs(): array
    {
        $merged = array_replace_recursive((array) $this->cronConfig->getJobs(), $this->databaseJobs());
        $jobs = [];
        foreach ($merged as $group => $groupJobs) {
            foreach ((array) $groupJobs as $code => $job) {
                $jobs[$group . '/' . $code] = [
                    'job_code' => (string) $code,
                    'group' => (string) $group,
                    'instance' => $job['instance'] ?? null,
                    'method' => $job['method'] ?? null,
                    'schedule' => is_string($job['schedule'] ?? null) ? $job['schedule'] : null,
                    'config_path' => is_string($job['config_path'] ?? null) ? $job['config_path'] : null,
                ];
            }
        }
        return $jobs;
    }

    private function databaseJobs(): array
    {
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchPairs(
            $connection->select()
                ->from($this->resource->getTableName('core_config_data'), ['path', 'value'])
                ->where('scope = ?', 'default')
                ->where('path LIKE ?', 'crontab/%/jobs/%')
        );

        $tree = [];
        foreach ($rows as $path => $value) {
            if (!preg_match(self::DB_JOB_PATH, (string) $path)) {
                continue;
            }
            $node = &$tree;
            foreach (explode('/', (string) $path) as $key) {
                if (!is_array($node)) {
                    $node = [];
                }
                $node = &$node[$key];
            }
            $node = $value;
            unset($node);
        }
        return $tree ? (array) $this->converter->convert($tree) : [];
    }
}
