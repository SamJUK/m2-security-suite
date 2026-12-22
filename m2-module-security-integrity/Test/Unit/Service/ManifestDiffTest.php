<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Test\Unit\Service;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityIntegrity\Service\DriftStore;
use SamJUK\SecurityIntegrity\Service\ManifestDiff;
use SamJUK\SecurityIntegrity\Service\SeverityPolicy;

class ManifestDiffTest extends TestCase
{
    private static function entry(string $hash, string $mode = '0644'): array
    {
        return ['hash' => $hash, 'size' => 10, 'mode' => $mode];
    }

    public function testReportsAddedChangedRemovedAndModeOnlyChanges(): void
    {
        $baseline = [
            'app/etc/env.php' => self::entry('a'),
            'vendor/x/y/Z.php' => self::entry('b'),
            'pub/index.php' => self::entry('c'),
            'composer.json' => self::entry('d'),
        ];
        $current = [
            'app/etc/env.php' => self::entry('a'),
            'vendor/x/y/Z.php' => self::entry('B'),
            'pub/index.php' => self::entry('c', '0755'),
            'vendor/x/y/New.php' => self::entry('e'),
        ];

        $changes = ManifestDiff::diff($baseline, $current);

        $this->assertSame(
            [
                'composer.json' => DriftStore::KIND_REMOVED,
                'pub/index.php' => DriftStore::KIND_CHANGED,
                'vendor/x/y/New.php' => DriftStore::KIND_ADDED,
                'vendor/x/y/Z.php' => DriftStore::KIND_CHANGED,
            ],
            array_map(fn (array $change) => $change['kind'], $changes)
        );
        $this->assertSame('b', $changes['vendor/x/y/Z.php']['before']['hash']);
        $this->assertSame('B', $changes['vendor/x/y/Z.php']['after']['hash']);
        $this->assertNull($changes['composer.json']['after']);
    }

    public function testIdenticalManifestsHaveNoChanges(): void
    {
        $manifest = ['composer.lock' => self::entry('a')];
        $this->assertSame([], ManifestDiff::diff($manifest, $manifest));
    }

    public function testDeployNeedsLockAndInstalledJsonTogether(): void
    {
        $lock = ['composer.lock' => ['kind' => DriftStore::KIND_CHANGED]];
        $installed = ['vendor/composer/installed.json' => ['kind' => DriftStore::KIND_CHANGED]];
        $this->assertTrue(ManifestDiff::looksLikeDeploy($lock + $installed));
        $this->assertFalse(ManifestDiff::looksLikeDeploy($lock));
        $this->assertFalse(ManifestDiff::looksLikeDeploy($installed));
        $this->assertTrue(ManifestDiff::isDeployManaged('vendor/magento/framework/App/Http.php'));
        $this->assertFalse(ManifestDiff::isDeployManaged('app/etc/env.php'));
    }

    public function testSeverityPolicy(): void
    {
        $this->assertSame(Severity::CRITICAL, SeverityPolicy::forFile('app/etc/env.php', DriftStore::KIND_CHANGED));
        $this->assertSame(Severity::CRITICAL, SeverityPolicy::forFile('pub/media/.htaccess', DriftStore::KIND_CHANGED));
        $this->assertSame(Severity::CRITICAL, SeverityPolicy::forFile('.htaccess', DriftStore::KIND_REMOVED));
        $this->assertSame(Severity::CRITICAL, SeverityPolicy::forFile('pub/index.php', DriftStore::KIND_CHANGED));
        $this->assertSame(Severity::CRITICAL, SeverityPolicy::forFile('vendor/composer/autoload_static.php', DriftStore::KIND_CHANGED));
        $this->assertSame(Severity::HIGH, SeverityPolicy::forFile('composer.lock', DriftStore::KIND_CHANGED));
        $this->assertSame(Severity::HIGH, SeverityPolicy::forFile('vendor/composer/installed.json', DriftStore::KIND_CHANGED));
        $this->assertSame(Severity::CRITICAL, SeverityPolicy::forFile('vendor/magento/module-checkout/Model/PaymentInformationManagement.php', DriftStore::KIND_CHANGED));
        $this->assertSame(Severity::HIGH, SeverityPolicy::forFile('vendor/magento/module-payment/Model/New.php', DriftStore::KIND_ADDED));
        $this->assertSame(Severity::HIGH, SeverityPolicy::forFile('vendor/magento/module-payment/Model/Old.php', DriftStore::KIND_REMOVED));
    }
}
