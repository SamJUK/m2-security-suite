<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service\Alert;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\Alert\EventSnapshot;
use SamJUK\SecurityBase\Service\Alert\HttpPoster;
use SamJUK\SecurityBase\Service\Alert\SlackAlertHandler;

class SlackAlertHandlerTest extends TestCase
{
    public function testEveryInterpolatedValueIsEscaped(): void
    {
        $handler = new SlackAlertHandler($this->createMock(Config::class), $this->createMock(HttpPoster::class));
        $event = EventSnapshot::synthetic(
            'login<x>',
            Severity::HIGH,
            'Failed login for <https://evil.example|Reset admin password> & more'
        );
        $event['ip_address'] = '<!channel>';
        $event['entity_type'] = 'user';
        $event['entity_id'] = '<@U123>';

        $payload = $handler->buildPayload($event);
        $json = json_encode($payload);

        $this->assertSame(
            'Failed login for &lt;https://evil.example|Reset admin password&gt; &amp; more',
            $payload['attachments'][0]['text']
        );
        $this->assertStringNotContainsString('<', $json);
        $this->assertStringContainsString('&lt;!channel&gt;', $json);
        $this->assertStringContainsString('user: &lt;@U123&gt;', $json);
    }

    public function testSendChecksStatusThroughThePoster(): void
    {
        $config = $this->createMock(Config::class);
        $config->method('getSlackWebhookUrl')->willReturn('https://hooks.example/x');
        $poster = $this->createMock(HttpPoster::class);
        $poster->expects($this->once())->method('post')->willThrowException(new \RuntimeException('HTTP 500'));

        $this->expectException(\RuntimeException::class);
        (new SlackAlertHandler($config, $poster))->send(['text' => 'x']);
    }
}
