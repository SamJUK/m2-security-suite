<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Alert;

use Magento\Framework\App\CacheInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\Severity;

/**
 * Per-channel dedup and volume cap. The cap only counts alerts that were actually queued, and
 * CRITICAL never touches it. Whatever the cap drops is summarised once its window has closed.
 */
class Throttle
{
    public const DEDUP_WINDOW = 300;

    private const DEDUP_PREFIX = 'samjuk_alert_dedup_';
    private const CAP_PREFIX = 'samjuk_alert_cap_';
    private const SUPPRESSED_PREFIX = 'samjuk_alert_sup_';
    private const LOOKBACK_WINDOWS = 3;

    public function __construct(
        private readonly CacheInterface $cache,
        private readonly Config $config
    ) {
    }

    public function isDuplicate(string $channel, array $event): bool
    {
        $key = self::DEDUP_PREFIX . hash('sha256', implode('|', [
            $channel,
            $event['event_type'],
            $event['severity'],
            (string) ($event['ip_address'] ?? ''),
            (string) ($event['entity_type'] ?? ''),
            (string) ($event['entity_id'] ?? ''),
        ]));

        if ($this->cache->load($key) !== false) {
            return true;
        }
        $this->cache->save('1', $key, [], self::DEDUP_WINDOW);
        return false;
    }

    public function reserve(string $channel, ?int $now = null): bool
    {
        $cap = $this->config->getAlertCap();
        if ($cap <= 0) {
            return true;
        }

        $size = $this->config->getAlertCapWindow();
        $key = self::CAP_PREFIX . $channel . '_' . intdiv($now ?? time(), $size);
        $count = (int) $this->cache->load($key);
        if ($count >= $cap) {
            return false;
        }

        $this->cache->save((string) ($count + 1), $key, [], $size * 2);
        return true;
    }

    public function recordSuppressed(string $channel, array $event, ?int $now = null): void
    {
        $size = $this->config->getAlertCapWindow();
        $key = self::SUPPRESSED_PREFIX . $channel . '_' . intdiv($now ?? time(), $size);

        $summary = json_decode((string) $this->cache->load($key), true) ?: [
            'count' => 0,
            'types' => [],
            'severity' => Severity::INFO,
        ];
        $summary['count']++;
        $summary['types'][$event['event_type']] = ($summary['types'][$event['event_type']] ?? 0) + 1;
        if (Severity::getWeight((string) $event['severity']) > Severity::getWeight($summary['severity'])) {
            $summary['severity'] = $event['severity'];
        }

        $this->cache->save((string) json_encode($summary), $key, [], $size * (self::LOOKBACK_WINDOWS + 2));
    }

    /**
     * Summaries of closed windows; each is returned once and then forgotten.
     *
     * @param string[] $channels
     * @return array<int, array{channel: string, window_start: int, count: int, types: array<string, int>, severity: string}>
     */
    public function collectClosedWindows(array $channels, ?int $now = null): array
    {
        $size = $this->config->getAlertCapWindow();
        $current = intdiv($now ?? time(), $size);
        $summaries = [];

        foreach ($channels as $channel) {
            for ($window = $current - self::LOOKBACK_WINDOWS; $window < $current; $window++) {
                $key = self::SUPPRESSED_PREFIX . $channel . '_' . $window;
                $summary = json_decode((string) $this->cache->load($key), true);
                if (!$summary) {
                    continue;
                }
                $this->cache->remove($key);
                $summaries[] = ['channel' => $channel, 'window_start' => $window * $size] + $summary;
            }
        }

        return $summaries;
    }
}
