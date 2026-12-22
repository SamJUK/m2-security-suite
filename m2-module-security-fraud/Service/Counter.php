<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Service;

use Magento\Framework\App\CacheInterface;

/**
 * Fixed-window counters in the cache backend for events too frequent to store a row for.
 * Read-modify-write, so concurrent requests can undercount slightly; never overcounts.
 */
class Counter
{
    private const PREFIX = 'samjuk_fraud_cnt_';

    public function __construct(
        private readonly CacheInterface $cache
    ) {
    }

    public function increment(string $key, int $window, int $now): int
    {
        $id = $this->id($key, $window, $now);
        $count = (int) $this->cache->load($id) + 1;
        $this->cache->save((string) $count, $id, [], $window);
        return $count;
    }

    /**
     * Adds a member to the window's set and returns how many distinct members it holds.
     */
    public function addDistinct(string $key, string $member, int $window, int $now, int $limit): int
    {
        $id = $this->id($key, $window, $now);
        $members = json_decode((string) $this->cache->load($id), true);
        $members = is_array($members) ? $members : [];
        if (count($members) < $limit && !in_array($member, $members, true)) {
            $members[] = $member;
            $this->cache->save((string) json_encode($members), $id, [], $window);
        }
        return count($members);
    }

    private function id(string $key, int $window, int $now): string
    {
        return self::PREFIX . sha1($key . '|' . intdiv($now, max(1, $window)));
    }
}
