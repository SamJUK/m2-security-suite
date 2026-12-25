<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Test\Unit\Service;

use Magento\Framework\App\Filesystem\DirectoryList;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Service\AlertService;
use SamJUK\SecurityIntegrity\Model\Config;
use SamJUK\SecurityIntegrity\Service\DriftStore;
use SamJUK\SecurityIntegrity\Service\EventLogger;
use SamJUK\SecurityIntegrity\Service\FileHasher;
use SamJUK\SecurityIntegrity\Service\Manifest;
use SamJUK\SecurityIntegrity\Service\ManifestBuilder;
use SamJUK\SecurityIntegrity\Service\ManifestStore;

class ManifestReadTest extends TestCase
{
    public function testUnreadableDirectoryDoesNotEraseTheBaselineOrRecordFalseRemovals(): void
    {
        $files = ['app/code/test.php' => ['hash' => 'abc', 'mode' => '0644', 'size' => 20]];
        $builder = $this->createStub(ManifestBuilder::class);
        $builder->method('collect')->willReturn([], [], $files);
        $builder->method('getUnreadable')->willReturn(['app/code'], ['app/code'], []);
        $store = $this->createMock(ManifestStore::class);
        $store->method('all')->willReturn($files);
        $store->expects(self::once())->method('replace')->with($files);
        $alerts = $this->createStub(AlertService::class);
        $alerts->method('groupDiscordFileChanges')->willReturnCallback(fn ($scan) => $scan());
        $manifest = new Manifest(
            $this->createStub(Config::class),
            $this->createStub(DirectoryList::class),
            $builder,
            $store,
            $this->createStub(DriftStore::class),
            $this->createStub(FileHasher::class),
            $this->createStub(EventLogger::class),
            $alerts
        );
        $result = $manifest->scan();
        self::assertSame([], $result['changes']);
        self::assertSame(1, $result['unreadable']);
        try {
            $manifest->baseline(null, 'cli');
            self::fail('Incomplete baseline accepted');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('unreadable', $e->getMessage());
        }
        self::assertSame(1, $manifest->baseline(null, 'cli')['files']);
    }
}
