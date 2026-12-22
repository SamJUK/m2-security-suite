<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Test\Unit\Console\Command;

use Magento\Framework\App\State;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityCsp\Console\Command\InventoryCommand;
use SamJUK\SecurityCsp\Model\ResourceModel\PageBaseline;
use SamJUK\SecurityCsp\Model\ResourceModel\Script;
use SamJUK\SecurityCsp\Service\Inventory;
use SamJUK\SecurityCsp\Service\PageScanner;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;

class InventoryCommandTest extends TestCase
{
    public function testHeadersListOnlyHeadersAndHandlers(): void
    {
        $defaults = ['route' => '/checkout/', 'status' => 'new', 'approved_by' => null, 'last_seen' => '2026-01-01'];
        $rows = [
            ['baseline_id' => 1, 'kind' => 'header', 'item' => 'Content-Security-Policy'] + $defaults,
            ['baseline_id' => 2, 'kind' => 'handler', 'item' => 'onclick'] + $defaults,
            ['baseline_id' => 3, 'kind' => 'inline', 'item' => 'script-hash'] + $defaults,
        ];
        $baseline = $this->createStub(PageBaseline::class);
        $baseline->method('getList')->willReturnCallback(static fn ($kinds) => array_filter(
            $rows,
            static fn ($row) => !$kinds || in_array($row['kind'], $kinds, true)
        ));
        $command = new CommandTester(new InventoryCommand(
            $this->createStub(Inventory::class),
            $this->createStub(PageScanner::class),
            $baseline,
            $this->createStub(Script::class),
            $this->createStub(State::class)
        ));

        self::assertSame(Command::SUCCESS, $command->execute(['--headers' => true]));
        self::assertStringContainsString('Content-Security-Policy', $command->getDisplay());
        self::assertStringContainsString('onclick', $command->getDisplay());
        self::assertStringNotContainsString('script-hash', $command->getDisplay());
    }

    public function testScanRequiresAtLeastOneRouteAndEveryRouteToComplete(): void
    {
        $scanner = $this->createMock(PageScanner::class);
        $result = ['items' => 1, 'new' => 1, 'changed' => 0, 'removed' => 0, 'note' => null];
        $success = ['/checkout/' => ['status' => 'baseline'] + $result];
        $failure = ['/onepage/' => ['status' => 'failed', 'note' => 'HTTP 503', 'items' => 0, 'new' => 0] + $result];
        $scanner->method('scan')->willReturn($success, $failure + $success, []);
        $command = new CommandTester(new InventoryCommand(
            $this->createMock(Inventory::class),
            $scanner,
            $this->createMock(PageBaseline::class),
            $this->createMock(Script::class),
            $this->createMock(State::class)
        ));

        self::assertSame(Command::SUCCESS, $command->execute(['--scan' => true]));
        self::assertSame(Command::FAILURE, $command->execute(['--scan' => true]));
        self::assertStringContainsString('HTTP 503', $command->getDisplay());
        self::assertStringContainsString('/checkout/', $command->getDisplay());
        self::assertSame(Command::FAILURE, $command->execute(['--scan' => true]));
    }
}
