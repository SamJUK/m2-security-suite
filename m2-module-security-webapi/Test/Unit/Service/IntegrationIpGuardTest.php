<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Test\Unit\Service;

use Magento\Framework\App\CacheInterface;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityWebapi\Model\Config;
use SamJUK\SecurityWebapi\Service\EventLogger;
use SamJUK\SecurityWebapi\Service\IntegrationIpGuard;
use SamJUK\SecurityWebapi\Service\IntegrationIpRules;
use SamJUK\SecurityWebapi\Service\IntegrationIpSeen;
use SamJUK\SecurityWebapi\Service\IpCidr;

class IntegrationIpGuardTest extends TestCase
{
    private array $cache = [];

    public function testNoRulesMeansUnrestricted(): void
    {
        $events = $this->createMock(EventLogger::class);
        $events->method('clientIp')->willReturn('198.51.100.1');
        $events->expects($this->never())->method('high');

        $this->assertFalse($this->guard('block', [], '198.51.100.1', $events)->check(7, 'rest'));
    }

    public function testAllowedIpPasses(): void
    {
        $events = $this->createMock(EventLogger::class);
        $events->method('clientIp')->willReturn('203.0.113.9');
        $events->expects($this->never())->method('high');

        $this->assertFalse($this->guard('block', ['203.0.113.0/24'], '203.0.113.9', $events)->check(7, 'rest'));
    }

    public function testMappedIpv6ClientMatchesIpv4Rule(): void
    {
        $this->assertFalse($this->guard('block', ['203.0.113.0/24'], '::ffff:203.0.113.9')->check(7, 'rest'));
    }

    public function testLogModeRecordsButAllows(): void
    {
        $events = $this->createMock(EventLogger::class);
        $events->method('clientIp')->willReturn('198.51.100.1');
        $events->expects($this->once())->method('high')->with('webapi.integration.ip_denied');

        $this->assertFalse($this->guard('log', ['203.0.113.0/24'], '198.51.100.1', $events)->check(7, 'graphql'));
    }

    public function testBlockModeRefusesAndThrottlesEvents(): void
    {
        $events = $this->createMock(EventLogger::class);
        $events->method('clientIp')->willReturn('198.51.100.1');
        $events->expects($this->once())->method('high');

        $guard = $this->guard('block', ['203.0.113.0/24'], '198.51.100.1', $events);
        $this->assertTrue($guard->check(7, 'rest'));
        $this->assertTrue($guard->check(7, 'rest'), 'still refused, event not repeated');
    }

    public function testOffModeNeverRefuses(): void
    {
        $this->assertFalse($this->guard('off', ['203.0.113.0/24'], '198.51.100.1')->check(7, 'rest'));
    }

    public function testNewIpEventOncePerCacheWindow(): void
    {
        $events = $this->createMock(EventLogger::class);
        $events->method('clientIp')->willReturn('198.51.100.1');
        $events->expects($this->once())->method('medium')->with('webapi.integration.new_ip');
        $seen = $this->createMock(IntegrationIpSeen::class);
        $seen->expects($this->once())->method('touch')->with(7, '198.51.100.1')->willReturn(true);

        $guard = $this->guard('log', [], '198.51.100.1', $events, $seen);
        $guard->check(7, 'rest');
        $guard->check(7, 'rest');
    }

    public function testKnownIpRaisesNothing(): void
    {
        $events = $this->createMock(EventLogger::class);
        $events->method('clientIp')->willReturn('198.51.100.1');
        $events->expects($this->never())->method('medium');
        $seen = $this->createMock(IntegrationIpSeen::class);
        $seen->method('touch')->willReturn(false);

        $this->guard('log', [], '198.51.100.1', $events, $seen)->check(7, 'rest');
    }

    private function guard(
        string $mode,
        array $cidrs,
        string $clientIp,
        ?EventLogger $events = null,
        ?IntegrationIpSeen $seen = null
    ): IntegrationIpGuard {
        $config = $this->createMock(Config::class);
        $config->method('getIntegrationAllowlistMode')->willReturn($mode);
        $config->method('getIntegrationNewIpMode')->willReturn('log');

        $rules = $this->createMock(IntegrationIpRules::class);
        $rules->method('forIntegration')->with(7)->willReturn($cidrs);

        if ($events === null) {
            $events = $this->createMock(EventLogger::class);
            $events->method('clientIp')->willReturn($clientIp);
        }

        $cache = $this->createMock(CacheInterface::class);
        $cache->method('load')->willReturnCallback(fn (string $key) => $this->cache[$key] ?? false);
        $cache->method('save')->willReturnCallback(function (string $value, string $key) {
            $this->cache[$key] = $value;
            return true;
        });

        return new IntegrationIpGuard(
            $config,
            $rules,
            $seen ?? $this->createMock(IntegrationIpSeen::class),
            new IpCidr(),
            $cache,
            $events
        );
    }
}
