<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Console\Command;

use Magento\Framework\Console\Cli;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Console\Command\EventsListCommand;
use SamJUK\SecurityBase\Console\Command\EventsTailCommand;
use SamJUK\SecurityBase\Service\EventQuery;
use Symfony\Component\Console\Tester\CommandTester;

class EventsCommandTest extends TestCase
{
    private const RECENT = [
        ['event_id' => 11, 'event_data' => null],
        ['event_id' => 10, 'event_data' => null],
    ];

    public function testListKeepsNewestFirst(): void
    {
        $query = $this->createMock(EventQuery::class);
        $query->expects(self::once())->method('fetch')->with([], 2)->willReturn(self::RECENT);
        $command = new CommandTester(new EventsListCommand($query));
        self::assertSame(Cli::RETURN_SUCCESS, $command->execute(['--limit' => 2, '--json' => true]));
        self::assertSame([11, 10], $this->ids($command));
    }

    public function testTailResumesAfterLastDisplayedRowAndKeepsCursorOnEmptyPoll(): void
    {
        $query = $this->createMock(EventQuery::class);
        $query->method('latestId')->willReturn(11, 12);
        $query->expects(self::once())->method('fetch')->with(['through_id' => 11], 2)->willReturn(self::RECENT);
        $cursors = [];
        $query->method('fetchAfter')->willReturnCallback(static function ($after) use (&$cursors) {
            $cursors[] = $after;
            if (count($cursors) === 2) {
                throw new \RuntimeException('stop polling');
            }
            return [];
        });
        $command = new CommandTester(new EventsTailCommand($query));
        if (function_exists('pcntl_signal')) {
            $handler = pcntl_signal_get_handler(SIGINT);
            $async = pcntl_async_signals();
        }
        try {
            $command->execute(['--lines' => 2, '--json' => true]);
        } catch (\RuntimeException $e) {
            self::assertSame('stop polling', $e->getMessage());
        } finally {
            if (function_exists('pcntl_signal')) {
                pcntl_signal(SIGINT, $handler);
                pcntl_async_signals($async);
            }
        }
        self::assertSame([10, 11], $this->ids($command));
        self::assertSame([11, 11], $cursors);
    }

    private function ids(CommandTester $command): array
    {
        $lines = explode("\n", trim($command->getDisplay()));
        return array_column(array_map('json_decode', $lines), 'event_id');
    }
}
