<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Service;

use Magento\Framework\App\CacheInterface;

/**
 * One alert per detector and key per window. Claimed keys also skip the count query, so an
 * attack in progress costs one cache read per detector instead of a COUNT.
 */
class AlertThrottle
{
    private const PREFIX = 'samjuk_acct_alert_';

    public function __construct(
        private readonly CacheInterface $cache
    ) {
    }

    public function isClaimed(string $key): bool
    {
        return $this->cache->load(self::PREFIX . sha1($key)) !== false;
    }

    public function claim(string $key, int $ttl): void
    {
        $this->cache->save('1', self::PREFIX . sha1($key), [], max(1, $ttl));
    }
}
