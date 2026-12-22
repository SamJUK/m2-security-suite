<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Test\Unit\Service;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityAccount\Service\EventLogger;
use SamJUK\SecurityBase\Service\SecurityEventService;

class EventLoggerTest extends TestCase
{
    public function testEventTypeAndModuleAreNotSwapped(): void
    {
        $service = $this->createMock(SecurityEventService::class);
        $service->expects($this->once())->method('createEvent')->with(
            'account.stuffing.ip',
            'HIGH',
            'account',
            'message',
            'ip',
            '198.51.100.7',
            ['count' => 10]
        );

        (new EventLogger($service))->log('HIGH', 'account.stuffing.ip', 'message', 'ip', '198.51.100.7', ['count' => 10]);
    }

    public function testRejectsUnknownSeverity(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        (new EventLogger($this->createMock(SecurityEventService::class)))->log('SEVERE', 'account.x', 'm');
    }

    public function testOversizedValuesAreCutToTheColumns(): void
    {
        $service = $this->createMock(SecurityEventService::class);
        $service->expects($this->once())->method('createEvent')->with(
            $this->anything(),
            $this->anything(),
            $this->anything(),
            $this->callback(fn (string $message) => strlen($message) <= 500),
            $this->anything(),
            $this->callback(fn (?string $id) => strlen((string) $id) <= 100)
        );

        (new EventLogger($service))->log('LOW', 'account.x', str_repeat('m', 900), 'ip', str_repeat('i', 300));
    }
}
