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

    private function deliver(string $url, array $event, string $project = '', string $environment = ''): array
    {
        $config = $this->createMock(Config::class);
        $config->method('getSlackWebhookUrl')->willReturn($url);
        $config->method('getDiscordProject')->willReturn($project);
        $config->method('getDiscordEnvironment')->willReturn($environment);
        $config->method('getDiscordStoreHost')->willReturn('shop.example.test');
        $poster = new class extends HttpPoster {
            public array $sent = [];

            public function __construct()
            {
            }

            public function post(string $url, string $body, array $headers = []): int
            {
                $this->sent = [$url, json_decode($body, true, flags: JSON_THROW_ON_ERROR)];
                return 200;
            }
        };
        $handler = new SlackAlertHandler($config, $poster);
        $payload = isset($event['attachments']) ? $event : $handler->buildPayload($event);
        $handler->send(json_decode(json_encode($payload, JSON_THROW_ON_ERROR), true, flags: JSON_THROW_ON_ERROR));
        return $poster->sent;
    }

    public function testDiscordShowsOneCompactEmbedWithTheProjectAndEnvironment(): void
    {
        $event = EventSnapshot::synthetic('account.bruteforce.ip', Severity::HIGH, '24 attempts from 1 IP in 5 minutes');
        $event['module'] = 'account';
        $event['created_at'] = '2026-01-15 11:42:00';
        $event['ip_address'] = '192.0.2.1';
        $event['store_url'] = 'https://other.example.test/';
        $url = 'https://discord.com/api/webhooks/123/example';
        [$target, $body] = $this->deliver($url . '/slack?thread_id=456', $event, 'Hyvä Demo', 'Production');
        self::assertSame($url . '?thread_id=456&wait=true', $target);
        self::assertSame(['parse' => []], $body['allowed_mentions']);
        self::assertSame([[
            'author' => ['name' => 'Hyvä Demo · Production'],
            'title' => 'HIGH · Repeated failed logins',
            'description' => $event['message'],
            'color' => 0xf18b24,
            'footer' => ['text' => 'Account · 11:42 UTC'],
        ]], $body['embeds']);
        self::assertArrayNotHasKey('attachments', $body);
    }

    public function testNativeDiscordUsesTheStoreHostAndFallbackForSyntheticAlerts(): void
    {
        $url = 'https://discord.com/api/v10/webhooks/123/example';
        foreach (['alert.test', 'alert.digest'] as $kind) {
            $event = EventSnapshot::synthetic($kind, Severity::INFO, 'Test message');
            [$target, $body] = $this->deliver($url, $event);
            self::assertSame($url . '?wait=true', $target);
            self::assertSame('shop.example.test', $body['embeds'][0]['author']['name']);
        }
        $event['store_url'] = 'https://store.example.test/path?key=private';
        [, $body] = $this->deliver($url, $event, '', 'Staging');
        self::assertSame('store.example.test · Staging', $body['embeds'][0]['author']['name']);
    }

    public function testUntrustedTextStaysCompactAndCannotCreateMaskedLinks(): void
    {
        $url = 'https://discord.com/api/webhooks/123/example/slack';
        $event = EventSnapshot::synthetic(
            'example.new_event',
            Severity::CRITICAL,
            "A & B\n[click](https://example.test) **bold** <@123> " . str_repeat('😀', 1000)
        );
        [, $body] = $this->deliver($url, $event, str_repeat('長', 300), 'Test');
        $embed = $body['embeds'][0];
        self::assertStringEndsWith(' · Test', $embed['author']['name']);
        self::assertSame('CRITICAL · Example new event', $embed['title']);
        self::assertStringStartsWith('A & B ', $embed['description']);
        self::assertStringNotContainsString('[click](', $embed['description']);
        self::assertStringNotContainsString('**bold**', $embed['description']);
        self::assertStringNotContainsString("\n", $embed['description']);
        self::assertStringEndsWith('…', $embed['description']);
        self::assertLessThanOrEqual(240, mb_strlen($embed['description']));
    }

    public function testPreviouslyQueuedDigestUsesOriginalTimeAndCurrentDeployment(): void
    {
        $payload = ['attachments' => [[
            'title' => ':warning: Security Alert: alert.digest',
            'text' => '3 alerts suppressed by the slack cap',
            'fields' => [
                ['title' => 'Severity', 'value' => 'HIGH'],
                ['title' => 'Module', 'value' => 'base'],
                ['title' => 'Store', 'value' => 'Unknown'],
            ],
            'ts' => 3600,
        ]]];
        [, $body] = $this->deliver('https://discord.com/api/webhooks/123/example/slack', $payload, 'Shop', 'QA');
        $embed = $body['embeds'][0];
        self::assertSame('Shop · QA', $embed['author']['name']);
        self::assertSame('HIGH · Suppressed alerts', $embed['title']);
        self::assertSame('Base · 01:00 UTC', $embed['footer']['text']);
    }

    public function testDiscordPreservesExplicitWaitAndDistinguishesFileAlerts(): void
    {
        $url = 'https://discord.com/api/webhooks/123/example';
        foreach (['hit' => 'Executable file detected', 'unexpected' => 'Unexpected file detected'] as $kind => $title) {
            $event = EventSnapshot::synthetic('integrity.tripwire.' . $kind, Severity::HIGH, 'File detected');
            [$target, $body] = $this->deliver($url . '/slack?wait=false&thread_id=456', $event);
            self::assertSame($url . '?wait=false&thread_id=456', $target);
            self::assertSame('HIGH · ' . $title, $body['embeds'][0]['title']);
        }
    }

    public function testOtherDestinationsKeepTheSlackPayload(): void
    {
        $event = EventSnapshot::synthetic('alert.test', Severity::INFO, 'Test');
        foreach (['https://hooks.slack.com/services/x', 'https://discord.com.example.test/api/webhooks/1/token/slack',
                  'https://discord.com/other/slack'] as $url) {
            [$target, $body] = $this->deliver($url, $event);
            self::assertSame($url, $target);
            self::assertSame('Test', $body['attachments'][0]['text']);
            self::assertArrayNotHasKey('embeds', $body);
        }
    }
}
