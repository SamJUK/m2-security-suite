<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Test\Unit\Service;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityIntegrity\Model\Config;
use SamJUK\SecurityIntegrity\Service\ComposerBaseline;
use SamJUK\SecurityIntegrity\Service\ManifestBuilder;
use SamJUK\SecurityIntegrity\Service\ManifestStore;

class ComposerBaselineTest extends TestCase
{
    public function testOnlyExplicitWatchedReleasePathsChange(): void
    {
        $config = $this->createStub(Config::class);
        $config->method('getManifestIncludes')->willReturn(['composer.lock', 'vendor/**', 'app/etc/*.php']);
        $config->method('getManifestExcludes')->willReturn(['vendor/composer/autoload_*.php']);
        $paths = ['composer.lock', 'vendor/composer/installed.json'];
        $files = array_fill_keys($paths, ['hash' => 'new']);
        $builder = $this->createStub(ManifestBuilder::class);
        $builder->method('collect')->willReturn($files + ['app/etc/env.php' => [], 'vendor/extra.php' => []]);
        $store = $this->createMock(ManifestStore::class);
        $store->method('getEntry')->willReturn(['hash' => 'old']);
        $store->expects(self::once())->method('replace')->with($files, $paths);
        self::assertSame($paths, (new ComposerBaseline($builder, $store, $config))->apply());
    }

    public function testMissingUnreadableOrUnbaselinedFilesPreventAllWrites(): void
    {
        $config = $this->createStub(Config::class);
        $config->method('getManifestIncludes')->willReturn(['composer.lock']);
        $files = ['composer.lock' => ['hash' => 'new']];
        $builder = $this->createStub(ManifestBuilder::class);
        $builder->method('collect')->willReturn([], $files, $files);
        $builder->method('getUnreadable')->willReturn([], ['composer.lock'], []);
        $store = $this->createMock(ManifestStore::class);
        $store->expects(self::never())->method('replace');
        $action = new ComposerBaseline($builder, $store, $config);
        for ($n = 0; $n < 3; $n++) {
            try {
                $action->apply();
                self::fail('Invalid baseline accepted');
            } catch (\RuntimeException $e) {
                self::assertNotEmpty($e->getMessage());
            }
        }
    }
}
