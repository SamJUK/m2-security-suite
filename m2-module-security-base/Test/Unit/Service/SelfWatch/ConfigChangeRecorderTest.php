<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service\SelfWatch;

use Magento\Backend\Model\Auth\Session;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Service\ClientIp;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityBase\Service\SelfWatch\ConfigChangeRecorder;

class ConfigChangeRecorderTest extends TestCase
{
    public function testSectionChangeEmitsOneHighEventWithMaskedSecrets(): void
    {
        $events = $this->createMock(SecurityEventService::class);
        $events->expects($this->once())->method('high')->willReturnCallback(
            function ($type, $module, $message, $entityType, $entityId, $data) {
                $this->assertSame(ConfigChangeRecorder::EVENT, $type);
                $this->assertSame('samjuk_security', $entityId);
                $this->assertStringContainsString('samjuk_security/blocklist/enforce_mode', $message);
                $this->assertSame(['old' => 'log', 'new' => 'off'], $data['changes']['samjuk_security/blocklist/enforce_mode']);
                $this->assertSame('[redacted]', $data['changes']['samjuk_security/alerting/webhook_secret']['new']);
                $this->assertSame('[redacted]', $data['changes']['samjuk_security/alerting/slack_webhook_url']['old']);
                $this->assertArrayNotHasKey('samjuk_security_account/general/retention_days', $data['changes']);
                return $this->createMock(\SamJUK\SecurityBase\Api\Data\SecurityEventInterface::class);
            }
        );

        $recorder = new ConfigChangeRecorder(
            $events,
            $this->createMock(Session::class),
            $this->createMock(ClientIp::class),
            $this->createMock(LoggerInterface::class)
        );
        $recorder->collect('samjuk_security/blocklist/enforce_mode', 'log', 'off', false);
        $recorder->collect('samjuk_security/alerting/webhook_secret', '0:3:abc', '0:3:def', true);
        $recorder->collect('samjuk_security/alerting/slack_webhook_url', 'https://hooks/x', 'https://hooks/y', false);
        $recorder->collect('samjuk_security_account/general/retention_days', '30', '60', false);

        $recorder->recordSection('samjuk_security', ['samjuk_security/blocklist/enforce_mode']);
    }

    public function testMaskedWebhookPathsNeedAnActualSave(): void
    {
        $events = $this->createMock(SecurityEventService::class);
        $recorded = [];
        $events->method('high')->willReturnCallback(
            function ($type, $module, $message, $entityType, $entityId, $data) use (&$recorded) {
                $recorded[] = $data['changes'];
                return $this->createMock(\SamJUK\SecurityBase\Api\Data\SecurityEventInterface::class);
            }
        );
        $recorder = new ConfigChangeRecorder(
            $events,
            $this->createMock(Session::class),
            $this->createMock(ClientIp::class),
            $this->createMock(LoggerInterface::class)
        );
        $paths = ['samjuk_security/alerting/slack_webhook_url', 'samjuk_security/alerting/webhook_url'];
        $recorder->recordSection('samjuk_security', $paths);
        $this->assertSame([], $recorded);
        $recorder->collect($paths[1], 'old', '', true);
        $recorder->recordSection('samjuk_security', [...$paths, 'samjuk_security/alerting/slack_enabled']);
        $this->assertSame([[
            $paths[1] => ['old' => '[redacted]', 'new' => ''],
            'samjuk_security/alerting/slack_enabled' => ['old' => null, 'new' => null],
        ]], $recorded);
    }

    public function testNothingChangedEmitsNothing(): void
    {
        $events = $this->createMock(SecurityEventService::class);
        $events->expects($this->never())->method('high');

        (new ConfigChangeRecorder(
            $events,
            $this->createMock(Session::class),
            $this->createMock(ClientIp::class),
            $this->createMock(LoggerInterface::class)
        ))->recordSection('samjuk_security', []);
    }

    public function testSuitePathPrefix(): void
    {
        $this->assertTrue(ConfigChangeRecorder::isSuitePath('samjuk_security_webapi/x/y'));
        $this->assertFalse(ConfigChangeRecorder::isSuitePath('web/secure/base_url'));
    }
}
