<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Service;

use Magento\Framework\App\CacheInterface;

/**
 * Which detectors fired for an IP, email hash or quote, and when. Block mode refuses the next
 * attempt from a tripped subject, and the order hold reads the same record.
 */
class Trips
{
    public const IP = 'ip';
    public const EMAIL = 'email';
    public const QUOTE = 'quote';

    private const PREFIX = 'samjuk_fraud_trip_';

    public function __construct(
        private readonly CacheInterface $cache
    ) {
    }

    public function record(string $type, string $value, string $eventType, int $now, int $ttl): void
    {
        $key = $this->id($type, $value);
        $trips = $this->load($key);
        $trips['expires_at'] = max($trips['expires_at'] ?? 0, $now + max(60, $ttl));
        $trips[$eventType] = $now;
        $this->cache->save((string) json_encode($trips), $key, [], $trips['expires_at'] - $now);
    }

    /**
     * @return array<string, int> event type => tripped at
     */
    public function forSubject(string $type, string $value): array
    {
        $trips = $this->load($this->id($type, $value));
        unset($trips['expires_at']);
        return $trips;
    }

    private function load(string $key): array
    {
        $trips = json_decode((string) $this->cache->load($key), true);
        return is_array($trips) ? array_map('intval', $trips) : [];
    }

    private function id(string $type, string $value): string
    {
        return self::PREFIX . sha1($type . ':' . $value);
    }
}
