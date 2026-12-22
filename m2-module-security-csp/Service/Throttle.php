<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Service;

use Magento\Framework\App\CacheInterface;

/**
 * Cache counters and one-shot claims. Not atomic: a burst can overshoot by a few, which is fine
 * for a report sink.
 */
class Throttle
{
    private const PREFIX = 'samjuk_csp_';

    public function __construct(
        private readonly CacheInterface $cache
    ) {
    }

    /**
     * Counts the hit and says whether it is within $limit for the current minute.
     */
    public function allowPerMinute(string $key, int $limit): bool
    {
        $cacheKey = self::PREFIX . 'rl_' . sha1($key) . '_' . intdiv(time(), 60);
        $count = (int) $this->cache->load($cacheKey) + 1;
        $this->cache->save((string) $count, $cacheKey, [], 120);
        return $count <= $limit;
    }

    public function incrementHour(string $key): int
    {
        $cacheKey = self::PREFIX . 'hr_' . sha1($key) . '_' . intdiv(time(), 3600);
        $count = (int) $this->cache->load($cacheKey) + 1;
        $this->cache->save((string) $count, $cacheKey, [], 3700);
        return $count;
    }

    /**
     * True for the first caller per key and $ttl.
     */
    public function claim(string $key, int $ttl): bool
    {
        $cacheKey = self::PREFIX . 'once_' . sha1($key);
        if ($this->cache->load($cacheKey) !== false) {
            return false;
        }
        $this->cache->save('1', $cacheKey, [], $ttl);
        return true;
    }
}
