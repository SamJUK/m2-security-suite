<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Test\Unit\Service;

use Magento\Framework\App\Filesystem\DirectoryList;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityIntegrity\Service\FileHasher;
use SamJUK\SecurityIntegrity\Service\FileWalker;
use SamJUK\SecurityIntegrity\Service\ManifestBuilder;

class ManifestBuilderTest extends TestCase
{
    public function testMissingAndUnreadableParentsAreDistinguished(): void
    {
        $root = sys_get_temp_dir() . '/manifest-' . bin2hex(random_bytes(6));
        $file = $root . '/module/Model/item.php';
        mkdir(dirname($file), 0755, true);
        file_put_contents($file, 'fixture');
        $directory = $this->createStub(DirectoryList::class);
        $directory->method('getRoot')->willReturn($root);
        $hasher = $this->createStub(FileHasher::class);
        $hasher->method('hashFile')->willReturn('fixture');
        $builder = new ManifestBuilder($directory, new FileWalker(), $hasher);
        try {
            foreach (['module/Model/item.php', 'module/Model/*.php', 'module/Model/**/*.php', '*/Model/*.php'] as $glob) {
                self::assertSame(['module/Model/item.php'], array_keys($builder->collect([$glob])));
                self::assertSame([], $builder->getUnreadable());
                chmod($root . '/module', 0000);
                clearstatcache();
                if (is_executable($root . '/module')) {
                    self::markTestSkipped('Run as a user subject to filesystem permissions.');
                }
                self::assertSame([], $builder->collect([$glob]));
                self::assertNotEmpty($builder->getUnreadable(), $glob);
                chmod($root . '/module', 0755);
                clearstatcache();
            }
            self::assertSame([], $builder->collect(['missing/*.php', 'missing/item.php', 'missing/**/*.php']));
            self::assertSame([], $builder->getUnreadable());
        } finally {
            chmod($root . '/module', 0755);
            unlink($file);
            rmdir(dirname($file));
            rmdir($root . '/module');
            rmdir($root);
        }
    }
}
