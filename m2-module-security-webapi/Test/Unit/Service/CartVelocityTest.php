<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Test\Unit\Service;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\CacheInterface;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityWebapi\Model\Config;
use SamJUK\SecurityWebapi\Service\CallerContext;
use SamJUK\SecurityWebapi\Service\CartVelocity;
use SamJUK\SecurityWebapi\Service\EventLogger;

class CartVelocityTest extends TestCase
{
    private const NOW = 1790000000;

    private array $cache = [];

    public function testLogModeRecordsOnceAndNeverRefuses(): void
    {
        $events = $this->events('198.51.100.1');
        $events->expects($this->once())->method('medium')->with('webapi.cart_velocity.exceeded');
        $velocity = $this->velocity('log', 3, $events);

        $refused = array_map(fn () => $velocity->register(self::NOW), range(1, 6));

        $this->assertSame([false, false, false, false, false, false], $refused);
    }

    public function testBlockModeRefusesAboveThreshold(): void
    {
        $velocity = $this->velocity('block', 3, $this->events('198.51.100.1'));

        $refused = array_map(fn () => $velocity->register(self::NOW), range(1, 5));

        $this->assertSame([false, false, false, true, true], $refused);
    }

    public function testNextWindowStartsAgain(): void
    {
        $velocity = $this->velocity('block', 1, $this->events('198.51.100.1'));

        $this->assertFalse($velocity->register(self::NOW));
        $this->assertTrue($velocity->register(self::NOW));
        $this->assertFalse($velocity->register(self::NOW + 600));
    }

    public function testCountsArePerIp(): void
    {
        $first = $this->velocity('block', 1, $this->events('198.51.100.1'));
        $second = $this->velocity('block', 1, $this->events('198.51.100.2'));

        $this->assertFalse($first->register(self::NOW));
        $this->assertFalse($second->register(self::NOW));
        $this->assertTrue($first->register(self::NOW));
    }

    public function testIntegrationsAreNotCounted(): void
    {
        $velocity = $this->velocity('block', 1, $this->events('198.51.100.1'), UserContextInterface::USER_TYPE_INTEGRATION);

        $this->assertFalse($velocity->register(self::NOW));
        $this->assertFalse($velocity->register(self::NOW));
        $this->assertSame([], $this->cache);
    }

    public function testOff(): void
    {
        $velocity = $this->velocity('off', 1, $this->events('198.51.100.1'));

        $this->assertFalse($velocity->register(self::NOW));
        $this->assertFalse($velocity->register(self::NOW));
    }

    private function events(string $ip): EventLogger
    {
        $events = $this->createMock(EventLogger::class);
        $events->method('clientIp')->willReturn($ip);
        return $events;
    }

    private function velocity(string $mode, int $threshold, EventLogger $events, ?int $userType = null): CartVelocity
    {
        $config = $this->createMock(Config::class);
        $config->method('getCartVelocityMode')->willReturn($mode);
        $config->method('getCartVelocityThreshold')->willReturn($threshold);
        $config->method('getCartVelocityWindow')->willReturn(600);

        $caller = $this->createMock(CallerContext::class);
        $caller->method('userType')->willReturn($userType ?? UserContextInterface::USER_TYPE_GUEST);

        $cache = $this->createMock(CacheInterface::class);
        $cache->method('load')->willReturnCallback(fn (string $key) => $this->cache[$key] ?? false);
        $cache->method('save')->willReturnCallback(function (string $value, string $key) {
            $this->cache[$key] = $value;
            return true;
        });

        return new CartVelocity($config, $caller, $cache, $events);
    }
}
