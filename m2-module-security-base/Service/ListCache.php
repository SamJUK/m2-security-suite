<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service;

use Magento\Framework\App\CacheInterface;

/**
 * Cache for allowlist/blocklist lookups. Every key carries a shared generation, so a single
 * bump() after any list write invalidates every cached lookup at once.
 */
class ListCache
{
    private const GENERATION_KEY = 'samjuk_security_list_gen';
    private const GENERATION_LIFETIME = 2592000;

    public function __construct(
        private readonly CacheInterface $cache
    ) {
    }

    public function load(string $key): string|false
    {
        return $this->cache->load($this->key($key));
    }

    public function save(string $key, string $value, int $lifetime): void
    {
        $this->cache->save($value, $this->key($key), [], $lifetime);
    }

    public function bump(): void
    {
        $this->cache->save(bin2hex(random_bytes(6)), self::GENERATION_KEY, [], self::GENERATION_LIFETIME);
    }

    private function key(string $key): string
    {
        $generation = $this->cache->load(self::GENERATION_KEY);
        if ($generation === false || $generation === '') {
            $this->bump();
            $generation = (string) $this->cache->load(self::GENERATION_KEY);
        }

        return $key . '_' . $generation;
    }
}
