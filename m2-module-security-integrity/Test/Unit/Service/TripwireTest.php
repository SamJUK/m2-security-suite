<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Test\Unit\Service;

use Magento\Framework\App\Filesystem\DirectoryList;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityIntegrity\Model\Config;
use SamJUK\SecurityIntegrity\Service\DriftStore;
use SamJUK\SecurityIntegrity\Service\EventLogger;
use SamJUK\SecurityIntegrity\Service\ExecutableDetector;
use SamJUK\SecurityIntegrity\Service\FileHasher;
use SamJUK\SecurityIntegrity\Service\FileWalker;
use SamJUK\SecurityIntegrity\Service\Quarantine;
use SamJUK\SecurityIntegrity\Service\SeenStore;
use SamJUK\SecurityIntegrity\Service\Tripwire;

class TripwireTest extends TestCase
{
    public function testSkippedSymlinkRootIsReportedWhileRealDirectoryIsScanned(): void
    {
        $root = sys_get_temp_dir() . '/tripwire-' . bin2hex(random_bytes(6));
        mkdir($root . '/shared', 0755, true);
        file_put_contents($root . '/shared/fixture.txt', 'fixture');
        symlink($root . '/shared', $root . '/media');
        try {
            $config = $this->createStub(Config::class);
            $config->method('getTripwireRoots')->willReturn(['media', 'missing', 'shared']);
            $tripwire = new Tripwire(
                $config,
                new DirectoryList($root),
                new ExecutableDetector(),
                new FileWalker(),
                $this->createStub(FileHasher::class),
                $this->createStub(SeenStore::class),
                $this->createStub(Quarantine::class),
                $this->createStub(DriftStore::class),
                $this->createStub(EventLogger::class)
            );
            $result = $tripwire->find();
            self::assertSame(1, $result['scanned']);
            self::assertSame(['media'], $result['unreadable']);
        } finally {
            unlink($root . '/media');
            unlink($root . '/shared/fixture.txt');
            rmdir($root . '/shared');
            rmdir($root);
        }
    }
}
