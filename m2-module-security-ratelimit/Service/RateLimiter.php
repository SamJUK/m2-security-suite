<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Service;

use Magento\Framework\App\CacheInterface;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Model\Config as BaseConfig;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityRatelimit\Model\Config;

/**
 * Token buckets in Redis. Every method fails open: an unreachable Redis returns "no opinion",
 * is not retried for 30 seconds, and logs one HIGH event per hour.
 */
class RateLimiter
{
    public const EVENT_UNAVAILABLE = 'ratelimit.backend.unavailable';

    private const DOWN_CACHE_KEY = 'samjuk_srl_backend_down';
    private const DOWN_EVENT_CACHE_KEY = 'samjuk_srl_backend_down_event';
    private const RETRY_AFTER_SECONDS = 30;
    private const EVENT_EVERY_SECONDS = 3600;

    /**
     * Refill min(capacity, tokens + elapsed * rate), debit, floor at -16 * capacity. Returns
     * "ratio tokens": ratio 1.0 means the budget is exactly spent, above 1.0 is over.
     */
    private const BUCKET_LUA = <<<'LUA'
local rate = tonumber(ARGV[1])
local capacity = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local cost = tonumber(ARGV[4])
local ttl = tonumber(ARGV[5])
local floor = -capacity * 16
local d = redis.call('HMGET', KEYS[1], 't', 'ts')
local tokens = tonumber(d[1])
local ts = tonumber(d[2])
if tokens == nil then tokens = capacity; ts = now end
local elapsed = now - ts
if elapsed < 0 then elapsed = 0 end
tokens = math.min(capacity, tokens + elapsed * rate)
tokens = tokens - cost
if tokens < floor then tokens = floor end
redis.call('HMSET', KEYS[1], 't', tokens, 'ts', now)
redis.call('EXPIRE', KEYS[1], ttl)
return tostring((capacity - tokens) / capacity) .. ' ' .. tostring(tokens)
LUA;

    private ?\Credis_Client $client = null;
    private bool $unavailable = false;
    private ?string $keyPrefix = null;

    public function __construct(
        private readonly RedisConnector $connector,
        private readonly CacheInterface $cache,
        private readonly SecurityEventService $events,
        private readonly LoggerInterface $logger,
        private readonly BaseConfig $baseConfig
    ) {
    }

    /**
     * @return array{ratio: float, tokens: float}|null null when Redis is unavailable
     */
    public function charge(string $bucket, float $cost, float $budget, int $windowSeconds): ?array
    {
        $redis = $this->redis();
        if ($redis === null) {
            return null;
        }
        try {
            $reply = (string) $redis->eval(
                self::BUCKET_LUA,
                [$this->prefix() . 't:' . $bucket],
                [$budget / $windowSeconds, $budget, microtime(true), $cost, $windowSeconds * 17]
            );
            [$ratio, $tokens] = array_map('floatval', explode(' ', $reply) + [1 => 0]);
            return ['ratio' => $ratio, 'tokens' => $tokens];
        } catch (\Throwable $e) {
            $this->fail($e);
            return null;
        }
    }

    public function poison(string $bucket, int $ttl): void
    {
        try {
            $this->redis()?->setEx($this->prefix() . 'poison:' . $bucket, $ttl, '1');
        } catch (\Throwable $e) {
            $this->fail($e);
        }
    }

    public function isPoisoned(string $bucket): bool
    {
        try {
            return (bool) $this->redis()?->exists($this->prefix() . 'poison:' . $bucket);
        } catch (\Throwable $e) {
            $this->fail($e);
            return false;
        }
    }

    /**
     * True at most once per key and ttl (SET NX), for sampling events.
     */
    public function once(string $key, int $ttl): bool
    {
        try {
            return (bool) $this->redis()?->set($this->prefix() . 'once:' . $key, '1', ['nx', 'ex' => $ttl]);
        } catch (\Throwable $e) {
            $this->fail($e);
            return false;
        }
    }

    private function prefix(): string
    {
        return $this->keyPrefix ??= 'srl:' . substr(
            hash_hmac('sha256', 'samjuk-ratelimit-redis-v1', $this->baseConfig->getInstallSecret()),
            0,
            16
        ) . ':';
    }

    private function redis(): ?\Credis_Client
    {
        if ($this->client !== null || $this->unavailable) {
            return $this->client;
        }
        if ($this->cache->load(self::DOWN_CACHE_KEY) !== false) {
            $this->unavailable = true;
            return null;
        }
        try {
            return $this->client = $this->connector->connect();
        } catch (\Throwable $e) {
            $this->fail($e);
            return null;
        }
    }

    private function fail(\Throwable $e): void
    {
        $this->client = null;
        $this->unavailable = true;
        $this->cache->save('1', self::DOWN_CACHE_KEY, [], self::RETRY_AFTER_SECONDS);
        $this->logger->warning('[SecurityRatelimit] Redis unavailable, letting requests through: ' . $e->getMessage());

        if ($this->cache->load(self::DOWN_EVENT_CACHE_KEY) !== false) {
            return;
        }
        $this->cache->save('1', self::DOWN_EVENT_CACHE_KEY, [], self::EVENT_EVERY_SECONDS);
        $this->events->high(
            self::EVENT_UNAVAILABLE,
            Config::MODULE,
            'Rate limiting cannot reach Redis and is letting every request through: ' . mb_substr($e->getMessage(), 0, 200),
            null,
            null,
            ['error' => mb_substr($e->getMessage(), 0, 500), 'retry_after_seconds' => self::RETRY_AFTER_SECONDS]
        );
    }
}
