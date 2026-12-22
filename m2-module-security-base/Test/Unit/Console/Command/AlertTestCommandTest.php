<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Console\Command;

use Magento\Framework\Console\Cli;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Console\Command\AlertTestCommand;
use SamJUK\SecurityBase\Service\Alert\ChannelInterface;
use SamJUK\SecurityBase\Service\Alert\ChannelPool;
use SamJUK\SecurityBase\Service\Alert\JsonlExporter;
use Symfony\Component\Console\Tester\CommandTester;

class AlertTestCommandTest extends TestCase
{
    public function testMissingDestinationFailsTheOverallTest(): void
    {
        $command = $this->command(false);
        self::assertSame(Cli::RETURN_FAILURE, $command->execute([]));
        self::assertStringContainsString('email: no destination configured', $command->getDisplay());
        self::assertStringNotContainsString('No alert channels', $command->getDisplay());
    }

    public function testConfiguredChannelSucceeds(): void
    {
        $command = $this->command(true);
        self::assertSame(Cli::RETURN_SUCCESS, $command->execute([]));
        self::assertStringContainsString('email: sent', $command->getDisplay());
    }

    private function command(bool $configured): CommandTester
    {
        $channel = $this->createMock(ChannelInterface::class);
        $channel->method('getCode')->willReturn('email');
        $channel->method('isEnabled')->willReturn(true);
        $channel->method('isConfigured')->willReturn($configured);
        $channel->expects($configured ? self::once() : self::never())->method('send');
        return new CommandTester(new AlertTestCommand(
            new ChannelPool([$channel]),
            $this->createMock(JsonlExporter::class)
        ));
    }
}
