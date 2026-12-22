<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Test\Unit\Service;

use Magento\Framework\App\Filesystem\DirectoryList;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityIntegrity\Service\DriftStore;
use SamJUK\SecurityIntegrity\Service\EventLogger;
use SamJUK\SecurityIntegrity\Service\FileHasher;
use SamJUK\SecurityIntegrity\Service\FileWalker;
use SamJUK\SecurityIntegrity\Service\PackageScan;

class PackageScanTest extends TestCase
{
    public function testSkippedVendorDirectoryDoesNotReportComplete(): void
    {
        $root = sys_get_temp_dir() . '/package-check-' . bin2hex(random_bytes(8));
        $dir = $root . '/vendor/acme/module';
        mkdir($dir, 0755, true);
        mkdir($root . '/vendor/composer');
        $files = ['composer.json', 'composer.lock', 'vendor/composer/installed.json',
            'vendor/composer/autoload_static.php', 'vendor/composer/autoload_files.php'];
        try {
            foreach ($files as $file) {
                file_put_contents($root . '/' . $file, '{"packages":[]}');
            }
            $scan = new PackageScan(
                new DirectoryList($root),
                new FileWalker(),
                $this->createMock(FileHasher::class),
                $this->createMock(DriftStore::class),
                $this->createMock(EventLogger::class)
            );
            self::assertTrue($scan->run()['complete']);
            chmod($dir, 0000);
            clearstatcache();
            if (is_readable($dir)) {
                self::markTestSkipped('Run as an unprivileged user');
            }
            self::assertFalse($scan->run()['complete']);
        } finally {
            chmod($dir, 0755);
            foreach ($files as $file) {
                unlink($root . '/' . $file);
            }
            foreach ([$dir, $root . '/vendor/acme', $root . '/vendor/composer', $root . '/vendor', $root] as $path) {
                rmdir($path);
            }
        }
    }
}
