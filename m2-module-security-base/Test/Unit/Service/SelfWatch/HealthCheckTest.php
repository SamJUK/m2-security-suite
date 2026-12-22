<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service\SelfWatch;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Select;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\ResourceModel\AlertQueue;
use SamJUK\SecurityBase\Model\ResourceModel\AllowlistEntry;
use SamJUK\SecurityBase\Model\ResourceModel\BlocklistEntry;
use SamJUK\SecurityBase\Service\Alert\ChannelPool;
use SamJUK\SecurityBase\Service\Alert\JsonlExporter;
use SamJUK\SecurityBase\Service\EventChainVerifier;
use SamJUK\SecurityBase\Service\SelfWatch\HealthCheck;
use SamJUK\SecurityBase\Service\SelfWatch\ModuleStateWatch;
use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;

class HealthCheckTest extends TestCase
{
    public function testLongIntervalJobsUseHistoryAfterMagentoPurgesCronRows(): void
    {
        $select = $this->createStub(Select::class);
        foreach (['from', 'where', 'group'] as $method) {
            $select->method($method)->willReturnSelf();
        }
        $db = $this->createStub(AdapterInterface::class);
        $db->method('select')->willReturn($select);
        $db->method('fetchRow')->willReturn(['depth' => 0, 'oldest' => null]);
        $db->method('fetchAll')->willReturn([]);
        $resource = $this->createStub(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($db);
        $chain = $this->createStub(EventChainVerifier::class);
        $chain->method('verify')->willReturn(['checked' => 0, 'break' => null, 'gaps' => []]);
        $history = $this->createStub(ScanHistory::class);
        $history->method('read')->willReturnCallback(static fn ($job) => [
            'status' => 'complete',
            'last_success' => time() - match ($job) {
                'modules' => 7200,
                'scorecard' => 86400 * 9,
                'retention' => 86400,
            },
        ]);

        $health = new HealthCheck(
            $this->createStub(Config::class),
            new ChannelPool(),
            $this->createStub(JsonlExporter::class),
            $this->createStub(AlertQueue::class),
            $resource,
            $chain,
            $this->createStub(ModuleStateWatch::class),
            $this->createStub(BlocklistEntry::class),
            $this->createStub(AllowlistEntry::class),
            $history
        );
        $checks = array_column($health->run(), 'status', 'check');
        self::assertSame(HealthCheck::FAIL, $checks['cron heartbeat']);
        self::assertSame(HealthCheck::OK, $checks['cron module_state_watch']);
        self::assertSame(HealthCheck::OK, $checks['cron retention_cleanup']);
        self::assertSame(HealthCheck::FAIL, $checks['cron hardening_weekly_audit']);
    }
}
