<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Test\Unit\Service;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Setup\Patch\PatchHistory;
use Magento\Framework\Encryption\EncryptorInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use SamJUK\SecurityAudit\Provider\ConfigProvider;
use SamJUK\SecurityAudit\Provider\WidgetInstanceProvider;
use SamJUK\SecurityAudit\Service\Auditor;
use SamJUK\SecurityAudit\Service\ChangeRecorder;
use SamJUK\SecurityAudit\Service\SnapshotStore;
use SamJUK\SecurityAudit\Service\SecretHasher;
use SamJUK\SecurityAudit\Setup\Patch\Data\EstablishBaseline;
use SamJUK\SecurityAudit\Service\StateHasher;
use SamJUK\SecurityBase\Model\Config;

class InstallationTest extends TestCase
{
    public function testOnlyWritesAfterTheFirstBaselineAreAudited(): void
    {
        $patches = $this->createMock(PatchHistory::class);
        $patches->method('isApplied')->with(EstablishBaseline::class)->willReturn(false, true);
        $auditor = $this->createMock(Auditor::class);
        $auditor->expects(self::once())->method('capture')->with('cms_page', [2]);
        $recorder = new ChangeRecorder(
            $auditor,
            $this->createStub(SnapshotStore::class),
            $this->createStub(ConfigProvider::class),
            $this->createStub(WidgetInstanceProvider::class),
            $this->createStub(ResourceConnection::class),
            new NullLogger(),
            $patches
        );
        $recorder->entity(ChangeRecorder::AFTER, 'cms_page', 1);
        $recorder->entity(ChangeRecorder::AFTER, 'cms_page', 2);
    }

    public function testEarlySavesDoNotPinThePreInstallConfiguration(): void
    {
        $config = $this->createStub(Config::class);
        $installed = false;
        $config->method('getInstallSecret')->willReturnCallback(static function () use (&$installed) {
            return $installed ? 'installed' : 'before-setup';
        });
        $encryptor = $this->createStub(EncryptorInterface::class);
        $states = new StateHasher($config);
        $fields = new SecretHasher($config, $encryptor);
        $row = ['name' => 'page'];
        $earlyState = $states->hash($row);
        $earlyField = $fields->hash('fixture');
        $installed = true;
        self::assertNotSame($earlyState, $states->hash($row));
        self::assertNotSame($earlyField, $fields->hash('fixture'));
        self::assertSame((new StateHasher($config))->hash($row), $states->hash($row));
        self::assertSame((new SecretHasher($config, $encryptor))->hash('fixture'), $fields->hash('fixture'));
    }
}
