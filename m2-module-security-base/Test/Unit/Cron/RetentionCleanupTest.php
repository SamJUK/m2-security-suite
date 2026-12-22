<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Cron;

use Magento\Framework\FlagManager;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Api\BlocklistRepositoryInterface;
use SamJUK\SecurityBase\Cron\RetentionCleanup;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\ResourceModel\SecurityEvent as SecurityEventResource;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;

class RetentionCleanupTest extends TestCase
{
    public function testZeroDaysDisablesCleanupAndUnknownSeverityFollowsInfo(): void
    {
        $days = [
            Severity::CRITICAL => 0,
            Severity::HIGH => 180,
            Severity::MEDIUM => 90,
            Severity::LOW => 30,
            Severity::INFO => 7,
        ];
        $config = $this->createMock(Config::class);
        $config->method('getRetentionDays')->willReturnCallback(fn (string $severity) => $days[$severity]);

        $resource = $this->createMock(SecurityEventResource::class);
        $deleted = [];
        $resource->method('deleteExpiredEvents')->willReturnCallback(
            function (string $severity, int $retention) use (&$deleted) {
                $deleted[$severity] = $retention;
                return 1;
            }
        );
        $resource->expects($this->once())->method('deleteExpiredUnknownSeverityEvents')->with(7)->willReturn(2);

        $flags = $this->createMock(FlagManager::class);
        $flags->expects(self::once())->method('saveFlag')->with('samjuk_security_scan_retention', self::callback(
            static fn ($row) => $row['status'] === 'complete' && is_int($row['last_success'])
        ));
        (new RetentionCleanup(
            $resource,
            $this->createMock(BlocklistRepositoryInterface::class),
            $config,
            $this->createMock(LoggerInterface::class),
            $this->createMock(\SamJUK\SecurityBase\Model\ResourceModel\AlertQueue::class),
            $this->createMock(\SamJUK\SecurityBase\Service\SecurityEventService::class),
            new ScanHistory($flags, $this->createStub(LoggerInterface::class))
        ))->execute();

        $this->assertArrayNotHasKey(Severity::CRITICAL, $deleted);
        $this->assertSame([Severity::HIGH => 180, Severity::MEDIUM => 90, Severity::LOW => 30, Severity::INFO => 7], $deleted);
    }

    public function testPreviewReportsDisabledSeverityWithoutCounting(): void
    {
        $config = $this->createMock(Config::class);
        $config->method('getRetentionDays')->willReturnCallback(
            fn (string $severity) => $severity === Severity::CRITICAL ? 0 : 30
        );
        $resource = $this->createMock(SecurityEventResource::class);
        $resource->method('countExpiredEvents')->willReturn(5);
        $resource->method('countExpiredUnknownSeverityEvents')->willReturn(1);

        $preview = (new RetentionCleanup(
            $resource,
            $this->createMock(BlocklistRepositoryInterface::class),
            $config,
            $this->createMock(LoggerInterface::class),
            $this->createMock(\SamJUK\SecurityBase\Model\ResourceModel\AlertQueue::class),
            $this->createMock(\SamJUK\SecurityBase\Service\SecurityEventService::class),
            $this->createStub(ScanHistory::class)
        ))->preview();

        $this->assertNull($preview[Severity::CRITICAL]['count']);
        $this->assertSame(5, $preview[Severity::HIGH]['count']);
        $this->assertSame(['days' => 30, 'count' => 1], $preview['UNKNOWN']);
    }
}
