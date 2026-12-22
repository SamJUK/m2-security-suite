<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Test\Unit\Service;

use Magento\Framework\App\CacheInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityRatelimit\Service\RateLimiter;
use SamJUK\SecurityRatelimit\Service\RedisConnector;

class RateLimiterTest extends TestCase
{
    private array $cache = [];

    public function testInstallationsSharingRedisHaveSeparateKeys(): void
    {
        $keys = [];
        $client = $this->createMock(\Credis_Client::class);
        $client->method('__call')->willReturnCallback(function ($method, $arguments) use (&$keys) {
            $keys[] = $arguments[0];
            return false;
        });
        $connector = $this->createMock(RedisConnector::class);
        $connector->method('connect')->willReturn($client);
        foreach (['first', 'second', 'first'] as $secret) {
            $config = $this->createMock(Config::class);
            $config->method('getInstallSecret')->willReturn($secret);
            $limiter = new RateLimiter(
                $connector,
                $this->cache(),
                $this->createMock(SecurityEventService::class),
                $this->createMock(LoggerInterface::class),
                $config
            );
            $limiter->isPoisoned('ip:203.0.113.7');
        }
        $this->assertCount(3, $keys);
        $this->assertSame($keys[0], $keys[2]);
        $this->assertNotSame($keys[0], $keys[1]);
    }

    public function testRedisDownFailsOpenWithOneEventAndNoRetryStorm(): void
    {
        $connector = $this->createMock(RedisConnector::class);
        $connector->expects($this->once())->method('connect')->willThrowException(new \RuntimeException('Connection to 10.255.255.1:6379 failed'));
        $events = $this->createMock(SecurityEventService::class);
        $events->expects($this->once())->method('high')->with(RateLimiter::EVENT_UNAVAILABLE);

        // One RateLimiter per request, as under PHP-FPM; the cache is shared between them.
        for ($request = 0; $request < 5; $request++) {
            $limiter = $this->limiter($connector, $events);
            $this->assertNull($limiter->charge('ip:203.0.113.7', 1.0, 5.0, 60));
            $this->assertFalse($limiter->isPoisoned('ip:203.0.113.7'));
            $this->assertFalse($limiter->once('evt', 60));
        }
    }

    public function testRetriesAfterTheBackoffButStillOneEventPerHour(): void
    {
        $connector = $this->createMock(RedisConnector::class);
        $connector->expects($this->exactly(2))->method('connect')->willThrowException(new \RuntimeException('down'));
        $events = $this->createMock(SecurityEventService::class);
        $events->expects($this->once())->method('high');

        $this->limiter($connector, $events)->charge('a', 1, 5, 60);
        unset($this->cache['samjuk_srl_backend_down']);
        $this->limiter($connector, $events)->charge('a', 1, 5, 60);
    }

    private function limiter(RedisConnector $connector, SecurityEventService $events): RateLimiter
    {
        return new RateLimiter(
            $connector,
            $this->cache(),
            $events,
            $this->createMock(LoggerInterface::class),
            $this->createMock(Config::class)
        );
    }

    private function cache(): CacheInterface
    {
        $cache = $this->createMock(CacheInterface::class);
        $cache->method('load')->willReturnCallback(fn ($key) => $this->cache[$key] ?? false);
        $cache->method('save')->willReturnCallback(function ($value, $key) {
            $this->cache[$key] = $value;
            return true;
        });
        return $cache;
    }
}
