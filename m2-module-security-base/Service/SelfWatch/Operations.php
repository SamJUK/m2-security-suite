<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\SelfWatch;

use Composer\InstalledVersions;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\ProductMetadataInterface;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Module\Manager;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\ResourceModel\AlertQueue;
use SamJUK\SecurityBase\Service\Alert\ChannelPool;
use SamJUK\SecurityBase\Service\Alert\TestDelivery;

/** Shared by Admin and the downloadable report. Only return fixed labels, versions, dates and counts. */
class Operations
{
    private const MODULES = ['Base', 'Account', 'Audit', 'Csp', 'Fraud', 'Integrity', 'Ratelimit', 'Webapi'];

    private const TABLES = [
        'Base' => ['events', 'event_chain', 'blocklist', 'allowlist', 'alert_queue'],
        'Account' => ['account_attempt'],
        'Audit' => ['audit_snapshot', 'audit_drift'],
        'Csp' => ['csp_origin', 'csp_report', 'csp_page_baseline', 'csp_script'],
        'Fraud' => ['fraud_attempt', 'fraud_signature'],
        'Integrity' => ['integrity_drift', 'integrity_manifest', 'integrity_tripwire_seen'],
        'Webapi' => ['api_allowed_ips', 'webapi_integration_ip_seen'],
    ];

    public function __construct(
        private readonly Config $config,
        private readonly ScopeConfigInterface $scope,
        private readonly Manager $modules,
        private readonly ProductMetadataInterface $product,
        private readonly ResourceConnection $resource,
        private readonly ScanHistory $history,
        private readonly Heartbeat $heartbeat,
        private readonly ChannelPool $channels,
        private readonly AlertQueue $queue
    ) {
    }

    public function report(): array
    {
        $package = 'samjuk/m2-security-suite';
        $version = self::version(InstalledVersions::isInstalled($package)
            ? InstalledVersions::getPrettyVersion($package) : null);
        $modules = [];
        foreach (self::MODULES as $name) {
            $enabled = $this->modules->isEnabled('SamJUK_Security' . $name);
            $modules[$name] = [
                'version' => $version,
                'mode' => $enabled ? $this->mode($name) : 'inactive',
            ];
        }

        $last = $this->heartbeat->lastRun();
        $db = $this->resource->getConnection();
        $tables = $db->getTables('%samjuk_security_%');
        $missing = [];
        foreach (self::TABLES as $module => $suffixes) {
            if ($modules[$module]['mode'] === 'inactive') {
                continue;
            }
            foreach ($suffixes as $suffix) {
                if (!in_array($this->resource->getTableName('samjuk_security_' . $suffix), $tables, true)) {
                    $missing[] = $suffix;
                }
            }
        }
        $dispatch = $db->fetchOne($db->select()
            ->from($this->resource->getTableName('cron_schedule'), ['MAX(finished_at)'])
            ->where('job_code = ?', 'samjuk_security_alert_dispatch')
            ->where('status = ?', 'success'));

        $findings = [];
        foreach (['Audit' => 'snapshot', 'Integrity' => 'manifest'] as $module => $suffix) {
            if ($modules[$module]['mode'] === 'inactive') {
                continue;
            }
            $prefix = 'samjuk_security_' . strtolower($module) . '_';
            $baseline = $this->resource->getTableName($prefix . $suffix);
            $drift = $this->resource->getTableName($prefix . 'drift');
            $findings[$module] = [
                'baseline' => in_array($baseline, $tables, true) && (bool) $db->fetchOne(
                    $db->select()->from($baseline, [new \Magento\Framework\DB\Sql\Expression('1')])->limit(1)
                ),
                'open' => in_array($drift, $tables, true)
                    ? (int) $db->fetchOne($db->select()->from($drift, ['COUNT(*)'])->where('status = ?', 'open'))
                    : null,
            ];
        }

        return [
            'schema' => 1,
            'generated_utc' => gmdate('Y-m-d H:i:s'),
            'magento' => self::version($this->product->getVersion()),
            'php' => self::version(PHP_VERSION),
            'monitoring_enabled' => $this->config->isEnabled(),
            'modules' => $modules,
            'missing_tables' => count($missing),
            'cron' => [
                'heartbeat' => $last ? gmdate('Y-m-d H:i:s', $last) : null,
                'dispatch' => $dispatch ?: null,
                'current' => $last && $last >= time() - Heartbeat::STALE_AFTER
                    && $dispatch && strtotime($dispatch . ' UTC') >= time() - 1800,
            ],
            'forwarding' => $this->config->getForwardedHeader() !== 'none',
            'trusted_proxies' => (bool) $this->config->getTrustedProxies(),
            'scans' => $this->scans($modules),
            'findings' => $findings,
            'alerts' => $this->alerts(!in_array('alert_queue', $missing, true)),
        ];
    }

    private static function version(?string $value): string
    {
        return preg_match('/^v?\d+\.\d+\.\d+(?:-(?:p|rc|alpha|beta)\d+)?$/iD', (string) $value)
            ? $value : 'unknown';
    }

    private function mode(string $name): string
    {
        if ($name === 'Base') {
            return $this->config->getEnforceMode();
        }
        $section = (array) $this->scope->getValue('samjuk_security_' . strtolower($name));
        if ($name === 'Ratelimit' && empty($section['general']['enabled'])) {
            return 'off';
        }
        if ($name === 'Csp') {
            return !empty($section['ingest']['enabled']) || !empty($section['guard']['enabled'])
                || !empty($section['page_scan']['enabled']) ? 'log' : 'off';
        }
        if ($name === 'Fraud' && !empty($section['hold']['enabled'])) {
            return 'hold';
        }
        $mode = in_array($name, ['Audit', 'Integrity'], true) ? 'log' : 'off';
        foreach ($section as $group) {
            foreach ((array) $group as $field => $value) {
                if (!preg_match('/(^mode$|_mode$|^rule_)/', (string) $field)) {
                    continue;
                }
                if (in_array($value, ['block', 'quarantine'], true)) {
                    return $value;
                }
                if ($value === 'log') {
                    $mode = 'log';
                }
            }
        }
        return $mode;
    }

    private function scans(array $modules): array
    {
        $jobs = ['modules' => 'Base', 'scorecard' => 'Base', 'audit' => 'Audit', 'account' => 'Account', 'fraud' => 'Fraud',
            'integrity' => 'Integrity', 'tripwire' => 'Integrity', 'pages' => 'Csp', 'guard' => 'Csp',
            'robots' => 'Ratelimit'];
        $rows = [];
        foreach ($jobs as $job => $module) {
            if ($modules[$module]['mode'] === 'inactive') {
                continue;
            }
            $enabled = match ($job) {
                'pages' => $this->scope->isSetFlag('samjuk_security_csp/page_scan/enabled'),
                'guard' => $this->scope->isSetFlag('samjuk_security_csp/guard/enabled'),
                'tripwire' => $this->scope->getValue('samjuk_security_integrity/tripwire/mode') !== 'off',
                'robots' => $modules[$module]['mode'] !== 'off'
                    && $this->scope->isSetFlag('samjuk_security_ratelimit/honeypot/enabled'),
                default => true,
            };
            $row = $this->history->read($job);
            $rows[$job] = [
                'status' => $enabled ? $row['status'] : 'off',
                'last_success' => $row['last_success'] ? gmdate('Y-m-d H:i:s', $row['last_success']) : null,
            ];
        }
        return $rows;
    }

    private function alerts(bool $available): array
    {
        $counts = $available ? $this->queue->countByChannelAndStatus() : [];
        $rows = [];
        foreach (TestDelivery::CHANNELS as $code) {
            $channel = $this->channels->get($code);
            $rows[$code] = [
                'status' => !$channel?->isEnabled() ? 'off' : ($channel->isConfigured() ? 'ready' : 'missing'),
                'pending' => $available ? ($counts[$code]['pending'] ?? 0) + ($counts[$code]['sending'] ?? 0) : null,
                'failed' => $available ? ($counts[$code]['failed'] ?? 0) : null,
                'last_sent' => $available ? $this->queue->getLastSentAt($code) : null,
            ];
        }
        return $rows;
    }
}
