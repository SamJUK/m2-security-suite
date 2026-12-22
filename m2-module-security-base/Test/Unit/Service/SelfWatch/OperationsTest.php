<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service\SelfWatch;

use Composer\InstalledVersions;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\ProductMetadataInterface;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Select;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\Module\Manager;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\ResourceModel\AlertQueue;
use SamJUK\SecurityBase\Service\Alert\ChannelInterface;
use SamJUK\SecurityBase\Service\Alert\ChannelPool;
use SamJUK\SecurityBase\Service\SelfWatch\Heartbeat;
use SamJUK\SecurityBase\Service\SelfWatch\Operations;
use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;
use SamJUK\SecurityBase\Test\Unit\Fake\FakeChannel;
use SamJUK\SecurityBase\Test\Unit\Fake\NoJitter;

class OperationsTest extends TestCase
{
    private array $tables = [];
    private array $settings = [];
    private array $inactive = [];
    private ?string $dispatch;
    private ?int $heartbeat;
    private string $magento = '2.4.8-p4';

    protected function setUp(): void
    {
        $this->dispatch = gmdate('Y-m-d H:i:s');
        $this->heartbeat = time();
        foreach (glob(dirname(__DIR__, 5) . '/m2-module-security-*/etc') as $directory) {
            if (is_file("$directory/db_schema.xml")) {
                foreach (simplexml_load_file("$directory/db_schema.xml")->table as $table) {
                    $this->tables[] = 'store_' . $table['name'];
                }
            }
            foreach (simplexml_load_file("$directory/config.xml")->default->children() as $name => $section) {
                foreach ($section->children() as $group => $fields) {
                    foreach ($fields->children() as $field => $value) {
                        $this->settings[$name][$group][$field] = (string) $value;
                    }
                }
            }
        }
    }

    public function testInstalledSuiteReportsRealDefaultsAndRetainsScanFailureHistory(): void
    {
        $report = $this->report();
        self::assertSame(0, $report['missing_tables']);
        self::assertSame('2.4.8-p4', $report['magento']);
        self::assertTrue($report['monitoring_enabled']);
        self::assertFalse($report['forwarding']);
        self::assertFalse($report['trusted_proxies']);
        self::assertCount(8, $report['modules']);
        $version = InstalledVersions::getPrettyVersion('samjuk/m2-security-suite');
        self::assertNotNull($version);
        foreach ($report['modules'] as $name => $row) {
            self::assertSame($version, $row['version']);
            self::assertSame($name === 'Ratelimit' ? 'off' : 'log', $row['mode'], $name);
        }
        self::assertSame('off', $report['scans']['robots']['status']);
        self::assertSame('off', $report['scans']['pages']['status']);
        self::assertSame('complete', $report['scans']['guard']['status']);
        self::assertSame(['status' => 'failed', 'last_success' => '2024-01-01 00:00:00'], $report['scans']['tripwire']);
    }

    public function testEnforcementAndForwardingSummaryOmitsOperatorSettings(): void
    {
        $this->settings['samjuk_security']['network']['forwarded_header'] = 'X-Forwarded-For';
        $this->settings['samjuk_security']['network']['trusted_proxies'] = '192.0.2.3';
        $this->settings['samjuk_security_account']['brute_force']['ip_mode'] = 'block';
        $this->settings['samjuk_security_webapi']['inspector']['rule_xml_entity'] = 'block';
        $this->settings['samjuk_security_fraud']['hold']['enabled'] = '1';
        $this->settings['samjuk_security_integrity']['tripwire']['mode'] = 'quarantine';
        $this->settings['samjuk_security_csp']['page_scan']['enabled'] = '1';
        $this->settings['samjuk_security_ratelimit']['general']['enabled'] = '1';
        $this->settings['samjuk_security_ratelimit']['backend']['server'] = 'cache.example.test';
        $this->magento = 'dev-private-feature';
        $report = $this->report();
        self::assertSame('block', $report['modules']['Account']['mode']);
        self::assertSame('block', $report['modules']['Webapi']['mode']);
        self::assertSame('hold', $report['modules']['Fraud']['mode']);
        self::assertSame('quarantine', $report['modules']['Integrity']['mode']);
        self::assertSame('complete', $report['scans']['pages']['status']);
        self::assertSame('complete', $report['scans']['robots']['status']);
        self::assertTrue($report['forwarding']);
        self::assertTrue($report['trusted_proxies']);
        self::assertSame('unknown', $report['magento']);
        $json = json_encode($report, JSON_THROW_ON_ERROR);
        foreach (['192.0.2.3', 'cache.example.test', 'dev-private-feature'] as $private) {
            self::assertStringNotContainsString($private, $json);
        }
    }

    public function testOutdatedOrMissingDispatchDoesNotPassWithFreshHeartbeat(): void
    {
        self::assertTrue($this->report()['cron']['current']);
        $this->dispatch = gmdate('Y-m-d H:i:s', time() - 1900);
        self::assertFalse($this->report()['cron']['current']);
        $this->dispatch = null;
        self::assertFalse($this->report()['cron']['current']);
        $this->dispatch = gmdate('Y-m-d H:i:s');
        $this->heartbeat = null;
        self::assertFalse($this->report()['cron']['current']);
    }

    public function testOnlyEnabledModulesNeedTablesAndOnlyAvailableQueuesHaveCounts(): void
    {
        $report = $this->report();
        self::assertSame(['baseline' => true, 'open' => 0], $report['findings']['Audit']);
        self::assertSame(['status' => 'ready', 'pending' => 5, 'failed' => 1, 'last_sent' => null], $report['alerts']['email']);
        self::assertSame('missing', $report['alerts']['slack']['status']);
        self::assertSame('off', $report['alerts']['webhook']['status']);

        $this->tables = array_diff($this->tables, [
            'store_samjuk_security_alert_queue', 'store_samjuk_security_audit_drift',
            'store_samjuk_security_integrity_manifest',
        ]);
        $this->inactive[] = 'SamJUK_SecurityIntegrity';
        $report = $this->report();
        self::assertSame(2, $report['missing_tables']);
        self::assertSame('inactive', $report['modules']['Integrity']['mode']);
        self::assertArrayNotHasKey('Integrity', $report['findings']);
        self::assertArrayNotHasKey('tripwire', $report['scans']);
        self::assertNull($report['findings']['Audit']['open']);
        self::assertSame(['status' => 'ready', 'pending' => null, 'failed' => null, 'last_sent' => null], $report['alerts']['email']);
    }

    private function report(): array
    {
        $scope = $this->createStub(ScopeConfigInterface::class);
        $value = function (string $path) {
            $value = $this->settings;
            foreach (explode('/', $path) as $part) {
                $value = $value[$part] ?? null;
            }
            return $value;
        };
        $scope->method('getValue')->willReturnCallback($value);
        $scope->method('isSetFlag')->willReturnCallback(static fn ($path) => (bool) $value($path));
        $config = new Config(
            $scope,
            $this->createStub(EncryptorInterface::class),
            $this->createStub(DeploymentConfig::class),
            new NoJitter()
        );
        $modules = $this->createStub(Manager::class);
        $modules->method('isEnabled')->willReturnCallback(fn ($name) => !in_array($name, $this->inactive, true));
        $product = $this->createStub(ProductMetadataInterface::class);
        $product->method('getVersion')->willReturn($this->magento);
        $heartbeat = $this->createStub(Heartbeat::class);
        $heartbeat->method('lastRun')->willReturn($this->heartbeat);
        $history = $this->createStub(ScanHistory::class);
        $history->method('read')->willReturnCallback(static fn ($job) => [
            'status' => $job === 'tripwire' ? 'failed' : 'complete', 'last_success' => 1704067200,
        ]);
        $slack = $this->createStub(ChannelInterface::class);
        $slack->method('getCode')->willReturn('slack');
        $slack->method('isEnabled')->willReturn(true);
        $slack->method('isConfigured')->willReturn(false);
        $channels = new ChannelPool([new FakeChannel('email'), $slack]);
        $queue = $this->createStub(AlertQueue::class);
        $queue->method('countByChannelAndStatus')->willReturn([
            'email' => ['pending' => 3, 'sending' => 2, 'failed' => 1, 'sent' => 7, 'cancelled' => 10],
        ]);
        return (new Operations(
            $config, $scope, $modules, $product, $this->resource(), $history, $heartbeat, $channels, $queue
        ))->report();
    }

    private function resource(): ResourceConnection
    {
        $resource = $this->createStub(ResourceConnection::class);
        $resource->method('getTableName')->willReturnCallback(static fn ($name) => 'store_' . $name);
        $db = $this->createStub(AdapterInterface::class);
        $db->method('getTables')->willReturn($this->tables);
        $select = $this->createStub(Select::class);
        $select->method('where')->willReturnSelf();
        $select->method('limit')->willReturnSelf();
        $select->method('from')->willReturnCallback(static function ($name) use (&$table, $select) {
            $table = $name;
            return $select;
        });
        $db->method('select')->willReturn($select);
        $db->method('fetchOne')->willReturnCallback(function () use (&$table) {
            return match ($table) {
                'store_cron_schedule' => $this->dispatch,
                'store_samjuk_security_audit_snapshot', 'store_samjuk_security_integrity_manifest' => 1,
                'store_samjuk_security_audit_drift', 'store_samjuk_security_integrity_drift' => 0,
            };
        });
        $resource->method('getConnection')->willReturn($db);
        return $resource;
    }
}
