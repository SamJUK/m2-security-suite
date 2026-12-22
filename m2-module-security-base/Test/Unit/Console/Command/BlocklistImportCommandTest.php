<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Console\Command;

use Magento\Framework\Filesystem\Driver\File;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Console\Command\BlocklistImportCommand;
use SamJUK\SecurityBase\Service\BlocklistService;
use Symfony\Component\Console\Tester\CommandTester;

class BlocklistImportCommandTest extends TestCase
{
    public function testOnlyJsonListsCanReplaceTheBlocklist(): void
    {
        $files = $this->createStub(File::class);
        $files->method('isExists')->willReturn(true);
        $files->method('fileGetContents')->willReturn(
            '{"entries":{}}',
            '{"entries":[]}',
            '{"entries":[{"type":"IP","value":"192.0.2.9"}]}'
        );
        $list = $this->createMock(BlocklistService::class);
        $list->expects(self::exactly(2))->method('import')->willReturnCallback(
            static function (array $data, bool $merge): int {
                self::assertFalse($merge);
                return count($data['entries']);
            }
        );
        $command = new CommandTester(new BlocklistImportCommand($list, $files));
        $args = ['--file' => 'entries.json', '--replace' => true];
        self::assertSame(1, $command->execute($args));
        self::assertSame(0, $command->execute($args));
        self::assertStringContainsString('imported 0 entries', $command->getDisplay());
        self::assertSame(0, $command->execute($args));
        self::assertStringContainsString('imported 1 entries', $command->getDisplay());
    }
}
