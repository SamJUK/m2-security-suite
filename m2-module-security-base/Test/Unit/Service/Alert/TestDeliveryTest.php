<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service\Alert;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Service\Alert\ChannelPool;
use SamJUK\SecurityBase\Service\Alert\HttpPoster;
use SamJUK\SecurityBase\Service\Alert\TestDelivery;
use SamJUK\SecurityBase\Service\Alert\WebhookAlertHandler;

class TestDeliveryTest extends TestCase
{
    public function testOnlySendsSyntheticEventToEnabledSavedDestination(): void
    {
        $config = $this->createMock(Config::class);
        $config->method('isWebhookEnabled')->willReturn(false, true, true);
        $config->method('getWebhookUrl')->willReturn(null, 'https://example.test/saved', 'https://example.test/saved');
        $poster = $this->createMock(HttpPoster::class);
        $poster->expects($this->once())->method('post')->willReturnCallback(
            function (string $url, string $body, array $headers): int {
                self::assertSame('https://example.test/saved', $url);
                self::assertSame('alert.test', $headers['X-Security-Event']);
                $event = json_decode($body, true, flags: JSON_THROW_ON_ERROR);
                self::assertSame('alert.test', $event['event_type']);
                self::assertNull($event['event_id']);
                self::assertNull($event['data']);
                return 204;
            }
        );
        $delivery = new TestDelivery(new ChannelPool([new WebhookAlertHandler($config, $poster)]));
        self::assertFalse($delivery->send('https://example.test/other'));
        self::assertFalse($delivery->send('email'));
        self::assertFalse($delivery->send('webhook'));
        self::assertFalse($delivery->send('webhook'));
        self::assertTrue($delivery->send('webhook'));
    }
}
