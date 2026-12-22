<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Test\Unit\Console\Command;

use Magento\Framework\Console\Cli;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityIntegrity\Console\Command\ScanCommand;
use SamJUK\SecurityIntegrity\Console\Command\TripwireCommand;
use SamJUK\SecurityIntegrity\Model\Config;
use SamJUK\SecurityIntegrity\Service\Scanner;
use SamJUK\SecurityIntegrity\Service\Tripwire;
use Symfony\Component\Console\Tester\CommandTester;

class ScanCommandTest extends TestCase
{
    public function testScanRequiresCompleteManifestAndPackageChecks(): void
    {
        $scanner = $this->createMock(Scanner::class);
        $result = ['packages' => [], 'packages_recorded' => 0, 'packages_complete' => true];
        $manifest = ['unreadable' => 0, 'changes' => [], 'recorded' => 0, 'deploy' => false, 'rebaselined' => []];
        $scanner->method('scan')->willReturn(
            ['manifest' => ['baseline' => true] + $manifest] + $result,
            ['manifest' => ['baseline' => true, 'unreadable' => 1] + $manifest] + $result,
            ['packages_complete' => false, 'manifest' => ['baseline' => true] + $manifest] + $result,
            ['manifest' => ['baseline' => false] + $manifest] + $result
        );
        $command = new CommandTester(new ScanCommand($scanner));
        self::assertSame(Cli::RETURN_SUCCESS, $command->execute([]));
        self::assertSame(Cli::RETURN_FAILURE, $command->execute([]));
        self::assertSame(Cli::RETURN_FAILURE, $command->execute([]));
        self::assertStringContainsString('Incomplete package scan', $command->getDisplay());
        self::assertSame(Cli::RETURN_FAILURE, $command->execute([]));
        self::assertStringContainsString('No manifest yet', $command->getDisplay());
    }

    public function testTripwireFailsIfTheWalkWasIncomplete(): void
    {
        $tripwire = $this->createMock(Tripwire::class);
        $result = ['hits' => [], 'scanned' => 250, 'seconds' => 10, 'timed_out' => false, 'unreadable' => []];
        $tripwire->method('run')->willReturn($result, ['timed_out' => true] + $result, ['unreadable' => ['var/tmp']] + $result);
        $command = new CommandTester(new TripwireCommand($tripwire, $this->createMock(Config::class)));
        self::assertSame(Cli::RETURN_SUCCESS, $command->execute([]));
        self::assertSame(Cli::RETURN_FAILURE, $command->execute([]));
        self::assertStringContainsString('stopped at the time limit', $command->getDisplay());
        self::assertSame(Cli::RETURN_FAILURE, $command->execute([]));
        self::assertStringContainsString('1 unreadable skipped', $command->getDisplay());
    }
}
