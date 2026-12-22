<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\SelfWatch;

use Magento\Framework\App\ResourceConnection;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\ResourceModel\AlertQueue;
use SamJUK\SecurityBase\Model\ResourceModel\AllowlistEntry;
use SamJUK\SecurityBase\Model\ResourceModel\BlocklistEntry;
use SamJUK\SecurityBase\Service\Alert\ChannelPool;
use SamJUK\SecurityBase\Service\Alert\JsonlExporter;
use SamJUK\SecurityBase\Service\ClientIp;
use SamJUK\SecurityBase\Service\EventChainVerifier;

class HealthCheck
{
    public const OK = 'OK';
    public const WARN = 'WARN';
    public const FAIL = 'FAIL';

    /**
     * Longest acceptable gap since the last successful run; null means "report only".
     */
    private const CRON_MAX_AGE = [
        'samjuk_security_alert_dispatch' => 1800,
        'samjuk_security_heartbeat' => Heartbeat::STALE_AFTER,
        'samjuk_security_retention_cleanup' => 93600,
        'samjuk_security_module_state_watch' => 93600,
        'samjuk_security_hardening_weekly_audit' => 691200,
    ];
    private const SCAN_JOBS = [
        'samjuk_security_retention_cleanup' => 'retention',
        'samjuk_security_module_state_watch' => 'modules',
        'samjuk_security_hardening_weekly_audit' => 'scorecard',
    ];
    private const MUST_HAVE_RUN = ['samjuk_security_alert_dispatch', 'samjuk_security_heartbeat'];
    private const QUEUE_MAX_AGE = 900;
    private const CHAIN_ROWS = 1000;

    public function __construct(
        private readonly Config $config,
        private readonly ChannelPool $channels,
        private readonly JsonlExporter $jsonl,
        private readonly AlertQueue $alertQueue,
        private readonly ResourceConnection $resource,
        private readonly EventChainVerifier $chainVerifier,
        private readonly ModuleStateWatch $moduleWatch,
        private readonly BlocklistEntry $blocklist,
        private readonly AllowlistEntry $allowlist,
        private readonly ScanHistory $history
    ) {
    }

    /**
     * @return array<int, array{check: string, status: string, detail: string}>
     */
    public function run(): array
    {
        return array_merge(
            $this->general(),
            $this->modules(),
            $this->enforcement(),
            $this->channels(),
            $this->queue(),
            $this->cron(),
            $this->chain(),
            $this->tables()
        );
    }

    private function general(): array
    {
        return [$this->result(
            'suite enabled',
            $this->config->isEnabled() ? self::OK : self::FAIL,
            $this->config->isEnabled() ? 'samjuk_security/general/enabled = 1' : 'master switch is off: nothing is logged or alerted'
        )];
    }

    private function modules(): array
    {
        $current = $this->moduleWatch->current();
        $snapshot = $this->moduleWatch->snapshot();
        $disabledSinceSnapshot = $snapshot === null ? [] : array_keys(array_filter(
            $snapshot,
            fn (int $state, string $module) => $state === 1 && ($current[$module] ?? 0) === 0,
            ARRAY_FILTER_USE_BOTH
        ));
        $off = array_keys(array_filter($current, fn (int $state) => $state === 0));

        $status = $disabledSinceSnapshot ? self::FAIL : ($off ? self::WARN : self::OK);
        $detail = $disabledSinceSnapshot
            ? 'disabled since last snapshot: ' . implode(', ', $disabledSinceSnapshot)
            : ($off ? 'disabled: ' . implode(', ', $off) : count($current) . ' watched modules enabled');
        if ($snapshot === null) {
            $detail .= ' (no snapshot yet; module watch cron has not run)';
        }

        return [$this->result('module state', $status, $detail)];
    }

    private function enforcement(): array
    {
        $mode = $this->config->getEnforceMode();
        $areas = $this->config->getEnforcedAreas();
        $results = [$this->result(
            'blocklist enforcement',
            self::OK,
            sprintf('mode %s, areas: %s', $mode, $areas ? implode(', ', $areas) : 'none')
        )];

        if ($mode === Config::ENFORCE_BLOCK && in_array('adminhtml', $areas, true) && !$this->config->getAdminIps()) {
            $results[] = $this->result('admin lockout risk', self::WARN, 'admin area is blocked on match but no admin IPs are allowlisted');
        }

        $header = $this->config->getForwardedHeader();
        $proxies = $this->config->getTrustedProxies();
        $results[] = $this->result(
            'client IP resolution',
            $header !== ClientIp::HEADER_NONE && !$proxies ? self::WARN : self::OK,
            $header === ClientIp::HEADER_NONE
                ? 'socket address (no forwarded header)'
                : sprintf('%s from %d trusted proxy range(s)%s', $header, count($proxies), $proxies ? '' : ': header is never trusted')
        );

        return $results;
    }

    private function channels(): array
    {
        $results = [];
        $enabled = 0;
        $since = gmdate('Y-m-d H:i:s', time() - 86400);

        foreach ($this->channels->all() as $code => $channel) {
            if (!$channel->isEnabled()) {
                $results[] = $this->result("alert channel $code", self::OK, 'disabled');
                continue;
            }
            $enabled++;
            $failed = $this->alertQueue->countFailedSince($code, $since);
            $lastSent = $this->alertQueue->getLastSentAt($code);
            $status = !$channel->isConfigured() || $failed > 0 ? self::FAIL : self::OK;
            $results[] = $this->result("alert channel $code", $status, sprintf(
                '%s, threshold %s, last sent %s, failed in 24h: %d',
                $channel->isConfigured() ? 'configured' : 'NO DESTINATION CONFIGURED',
                $channel->getSeverityThreshold(),
                $lastSent ? $lastSent . ' UTC' : 'never',
                $failed
            ));
        }

        $results[] = $this->result(
            'jsonl export',
            self::OK,
            $this->jsonl->isEnabled() ? 'on: ' . $this->jsonl->getPath() : 'off'
        );
        if ($enabled === 0) {
            $results[] = $this->result('alerting', self::WARN, 'no alert channel is enabled');
        }

        return $results;
    }

    private function queue(): array
    {
        $connection = $this->resource->getConnection();
        $table = $this->resource->getTableName('samjuk_security_alert_queue');
        $row = $connection->fetchRow(
            $connection->select()
                ->from($table, ['depth' => 'COUNT(*)', 'oldest' => 'MIN(created_at)'])
                ->where('status IN (?)', [AlertQueue::STATUS_PENDING, AlertQueue::STATUS_SENDING])
        );
        $depth = (int) $row['depth'];
        $age = $row['oldest'] ? time() - (int) strtotime($row['oldest'] . ' UTC') : 0;

        return [$this->result(
            'alert queue',
            $depth > 0 && $age > self::QUEUE_MAX_AGE ? self::FAIL : self::OK,
            $depth ? sprintf('%d waiting, oldest %d min', $depth, intdiv($age, 60)) : 'empty'
        )];
    }

    private function cron(): array
    {
        $connection = $this->resource->getConnection();
        $table = $this->resource->getTableName('cron_schedule');
        $rows = $connection->fetchAll(
            $connection->select()
                ->from($table, [
                    'job_code',
                    'last_success' => new \Magento\Framework\DB\Sql\Expression("MAX(IF(status = 'success', finished_at, NULL))"),
                    'last_error' => new \Magento\Framework\DB\Sql\Expression("MAX(IF(status IN ('error', 'missed'), scheduled_at, NULL))"),
                ])
                ->where('job_code LIKE ?', 'samjuk_security%')
                ->group('job_code')
        );
        $byJob = array_column($rows, null, 'job_code');

        $results = [];
        foreach (array_unique(array_merge(array_keys(self::CRON_MAX_AGE), array_keys($byJob))) as $job) {
            $last = $byJob[$job]['last_success'] ?? null;
            if (isset(self::SCAN_JOBS[$job])) {
                $recorded = $this->history->read(self::SCAN_JOBS[$job])['last_success'];
                if ($recorded && (!$last || $recorded > strtotime($last . ' UTC'))) {
                    $last = gmdate('Y-m-d H:i:s', $recorded);
                }
            }
            $age = $last ? time() - (int) strtotime($last . ' UTC') : null;
            $maxAge = self::CRON_MAX_AGE[$job] ?? null;

            $status = self::OK;
            if ($maxAge !== null && $age === null) {
                $status = in_array($job, self::MUST_HAVE_RUN, true) ? self::FAIL : self::WARN;
            } elseif ($maxAge !== null && $age > $maxAge) {
                $status = self::FAIL;
            }

            $detail = $last ? sprintf('last success %s UTC (%s ago)', $last, $this->ago((int) $age)) : 'never succeeded';
            if (!empty($byJob[$job]['last_error'])) {
                $detail .= sprintf(', last error/missed %s UTC', $byJob[$job]['last_error']);
            }
            $results[] = $this->result('cron ' . substr($job, strlen('samjuk_security_')), $status, $detail);
        }

        return $results;
    }

    private function chain(): array
    {
        $result = $this->chainVerifier->verify(null, self::CHAIN_ROWS);
        if ($result['break'] !== null) {
            return [$this->result('event hash chain', self::FAIL, sprintf(
                'broken at #%d: %s',
                $result['break']['event_id'],
                $result['break']['reason']
            ))];
        }

        return [$this->result('event hash chain', self::OK, sprintf(
            'last %d events intact%s',
            $result['checked'],
            $result['gaps'] ? sprintf(', %d id gap(s)', count($result['gaps'])) : ''
        ))];
    }

    private function tables(): array
    {
        $connection = $this->resource->getConnection();
        $counts = [];
        foreach (['samjuk_security_events', 'samjuk_security_alert_queue', 'samjuk_security_blocklist', 'samjuk_security_allowlist'] as $table) {
            $counts[] = sprintf(
                '%s %d',
                substr($table, strlen('samjuk_security_')),
                (int) $connection->fetchOne($connection->select()->from($this->resource->getTableName($table), ['COUNT(*)']))
            );
        }

        return [
            $this->result('table rows', self::OK, implode(', ', $counts)),
            $this->result('lists', self::OK, sprintf(
                '%d active blocklist entries, %d active allowlist entries',
                $this->blocklist->countActive(),
                $this->allowlist->countActive()
            )),
        ];
    }

    private function ago(int $seconds): string
    {
        return match (true) {
            $seconds < 120 => $seconds . 's',
            $seconds < 7200 => intdiv($seconds, 60) . 'm',
            $seconds < 172800 => intdiv($seconds, 3600) . 'h',
            default => intdiv($seconds, 86400) . 'd',
        };
    }

    private function result(string $check, string $status, string $detail): array
    {
        return ['check' => $check, 'status' => $status, 'detail' => $detail];
    }
}
