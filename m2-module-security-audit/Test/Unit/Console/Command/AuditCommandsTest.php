<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Test\Unit\Console\Command;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityAudit\Console\Command\BaselineCommand;
use SamJUK\SecurityAudit\Console\Command\DriftCommand;
use SamJUK\SecurityAudit\Console\Command\ScanCommand;
use SamJUK\SecurityAudit\Service\Auditor;
use SamJUK\SecurityAudit\Service\DriftStore;
use SamJUK\SecurityBase\Service\SecurityEventService;
use Symfony\Component\Console\Tester\CommandTester;

final class AuditCommandsTest extends TestCase
{
    public function testOnlySuccessfulBaselineEmitsResetEvent(): void
    {
        $auditor = $this->createStub(Auditor::class);
        $auditor->method('baseline')->willReturnCallback(static fn ($type) => match ($type) {
            'cms_block' => ['cms_block' => 3],
            default => throw new \InvalidArgumentException('Unknown entity'),
        });
        $events = $this->createMock(SecurityEventService::class);
        $events->expects(self::once())->method('high')->with(
            'audit.baseline.reset',
            Auditor::MODULE,
            self::stringContains('cms_block=3')
        );
        $tester = new CommandTester(new BaselineCommand($auditor, $events));
        self::assertSame(1, $tester->execute(['--type' => 'unknown']));
        self::assertStringContainsString('Unknown entity', $tester->getDisplay());
        self::assertSame(0, $tester->execute(['--type' => 'cms_block']));
        self::assertStringContainsString('Baseline taken: cms_block=3', $tester->getDisplay());
    }

    public function testScanDistinguishesInvalidTypeFromDriftAndNoChange(): void
    {
        $auditor = $this->createStub(Auditor::class);
        $auditor->method('scan')->willReturnCallback(static fn ($type) => match ($type) {
            null => [['drift_id' => 12, 'severity' => 'HIGH', 'message' => 'Updated <info>']],
            'cms_page' => [],
            default => throw new \InvalidArgumentException('Unknown entity'),
        });
        $tester = new CommandTester(new ScanCommand($auditor));
        self::assertSame(1, $tester->execute(['--type' => 'unknown']));
        self::assertStringContainsString('Unknown entity', $tester->getDisplay());
        self::assertSame(0, $tester->execute(['--type' => 'cms_page']));
        self::assertSame('No new drift.', trim($tester->getDisplay()));
        self::assertSame(0, $tester->execute([]));
        self::assertSame("#12 [HIGH] Updated <info>\n1 new drift(s).", trim($tester->getDisplay(true)));
    }

    public function testJsonKeepsTheEntireDiffAndEmptyOutputIsMachineReadable(): void
    {
        $row = [
            'drift_id' => 3, 'detected_at' => '2026-01-02', 'status' => 'open',
            'entity_type' => 'cms_page', 'entity_id' => '9', 'kind' => 'changed',
            'diff' => ['title' => str_repeat('é', 310) . "<info>\nnew"], 'acknowledged_by' => null,
        ];
        $store = $this->createMock(DriftStore::class);
        $store->expects(self::exactly(4))->method('fetch')->with(true, 1, 'cms_page')
            ->willReturn([$row], [$row], [], []);
        $tester = new CommandTester(new DriftCommand($store));
        $args = ['--type' => 'cms_page', '--open' => true, '--limit' => '0'];
        $json = $args + ['--json' => true];
        self::assertSame(0, $tester->execute($json));
        self::assertSame(1, substr_count($tester->getDisplay(), "\n"));
        self::assertSame($row, json_decode($tester->getDisplay(), true, 512, JSON_THROW_ON_ERROR));
        self::assertSame(0, $tester->execute($args));
        self::assertStringContainsString('#3 2026-01-02', $tester->getDisplay());
        self::assertStringNotContainsString('<info>', $tester->getDisplay());
        self::assertSame(0, $tester->execute($json));
        self::assertSame('', $tester->getDisplay());
        self::assertSame(0, $tester->execute($args));
        self::assertSame('No drift.', trim($tester->getDisplay()));
    }
}
