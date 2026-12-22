<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service\Alert;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Service\Alert\HttpPoster;
use SamJUK\SecurityBase\Service\Alert\WebhookAlertHandler;

class WebhookAlertHandlerTest extends TestCase
{
    public function testSignatureCoversTimestampAndBody(): void
    {
        $body = '{"event_type":"x"}';
        $expected = hash_hmac('sha256', '1700000000.' . $body, 's3cret');

        $this->assertSame($expected, WebhookAlertHandler::sign('s3cret', 1700000000, $body));
        $this->assertNotSame($expected, WebhookAlertHandler::sign('s3cret', 1700000001, $body), 'replayed timestamp changes the MAC');
    }

    public function testSendAddsTimestampAndSignatureHeaders(): void
    {
        $config = $this->createMock(Config::class);
        $config->method('getWebhookUrl')->willReturn('https://siem.example/hook');
        $config->method('getWebhookSecret')->willReturn('s3cret');

        $poster = $this->createMock(HttpPoster::class);
        $poster->expects($this->once())->method('post')->willReturnCallback(
            function (string $url, string $body, array $headers) {
                $this->assertSame('https://siem.example/hook', $url);
                $this->assertArrayHasKey('X-Security-Timestamp', $headers);
                $this->assertEqualsWithDelta(time(), (int) $headers['X-Security-Timestamp'], 5);
                $this->assertSame(
                    hash_hmac('sha256', $headers['X-Security-Timestamp'] . '.' . $body, 's3cret'),
                    $headers['X-Security-Signature']
                );
                return 200;
            }
        );

        (new WebhookAlertHandler($config, $poster))->send(['event_type' => 'x', 'severity' => 'HIGH']);
    }

    public function testNoSecretMeansNoSignature(): void
    {
        $handler = new WebhookAlertHandler($this->createMock(Config::class), $this->createMock(HttpPoster::class));
        $this->assertSame([], $handler->signatureHeaders('{}', time()));
    }
}
