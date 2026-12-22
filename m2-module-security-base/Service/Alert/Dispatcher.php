<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Alert;

use Magento\Framework\App\CacheInterface;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\ResourceModel\AlertQueue;
use SamJUK\SecurityBase\Service\SecurityEventService;

class Dispatcher
{
    public const MAX_ATTEMPTS = 4;
    public const BATCH_SIZE = 100;

    private const BACKOFF_SECONDS = [1 => 60, 2 => 300, 3 => 900];
    private const FAILURE_EVENT_PREFIX = 'samjuk_alert_chfail_';
    private const FAILURE_EVENT_THROTTLE = 3600;

    public function __construct(
        private readonly AlertQueue $queue,
        private readonly ChannelPool $channels,
        private readonly Throttle $throttle,
        private readonly CacheInterface $cache,
        private readonly SecurityEventService $eventService,
        private readonly LoggerInterface $logger,
        private readonly Config $config
    ) {
    }

    /**
     * @return array{sent: int, retry: int, failed: int, skipped: int, digests: int}
     */
    public function run(int $limit = self::BATCH_SIZE): array
    {
        $stats = ['sent' => 0, 'retry' => 0, 'failed' => 0, 'skipped' => 0, 'digests' => 0];
        if (!$this->config->isEnabled()) {
            return $stats;
        }
        $stats['digests'] = $this->enqueueDigests();
        foreach ($this->queue->getDueIds($limit) as $queueId) {
            $stats[$this->deliver($queueId)]++;
        }
        return $stats;
    }

    /**
     * @return string sent|retry|failed|skipped
     */
    public function deliver(int $queueId): string
    {
        if (!$this->config->isEnabled()) {
            return 'skipped';
        }
        $row = $this->queue->claim($queueId);
        if ($row === null) {
            return 'skipped';
        }

        $channel = $this->channels->get((string) $row['channel']);
        try {
            if ($channel === null) {
                throw new \RuntimeException(sprintf('Unknown alert channel "%s"', $row['channel']));
            }
            if (!$channel->isEnabled()) {
                $this->queue->markCancelled($queueId);
                return 'skipped';
            }
            $channel->send(json_decode((string) $row['payload'], true) ?: []);
            $this->queue->markSent($queueId);
            return 'sent';
        } catch (\Throwable $e) {
            $attempts = (int) $row['attempts'];
            if ($attempts >= self::MAX_ATTEMPTS) {
                $this->queue->markFailed($queueId, $e->getMessage());
                $this->reportChannelFailure((string) $row['channel'], $e->getMessage());
                return 'failed';
            }
            $this->queue->markRetry($queueId, self::BACKOFF_SECONDS[$attempts] ?? 900, $e->getMessage());
            return 'retry';
        }
    }

    private function enqueueDigests(): int
    {
        $count = 0;
        foreach ($this->throttle->collectClosedWindows(array_keys($this->channels->all())) as $summary) {
            $channel = $this->channels->get($summary['channel']);
            if ($channel === null || !$channel->isEnabled()) {
                continue;
            }

            arsort($summary['types']);
            $types = implode(', ', array_map(
                fn (string $type, int $n) => sprintf('%s (%d)', $type, $n),
                array_keys($summary['types']),
                $summary['types']
            ));
            $event = EventSnapshot::synthetic(
                'alert.digest',
                $summary['severity'],
                sprintf('%d alerts suppressed by the %s cap (types: %s)', $summary['count'], $channel->getCode(), $types),
                $summary
            );
            $this->queue->enqueue(null, $channel->getCode(), $channel->buildPayload($event));
            $count++;
        }
        return $count;
    }

    private function reportChannelFailure(string $channel, string $error): void
    {
        $key = self::FAILURE_EVENT_PREFIX . $channel;
        if ($this->cache->load($key) !== false) {
            return;
        }
        $this->cache->save('1', $key, [], self::FAILURE_EVENT_THROTTLE);

        try {
            $this->eventService->high(
                'alert.channel.failed',
                'base',
                sprintf('Alert channel %s failed %d delivery attempts: %s', $channel, self::MAX_ATTEMPTS, mb_substr($error, 0, 200)),
                'alert_channel',
                $channel,
                ['error' => mb_substr($error, 0, 1000)]
            );
        } catch (\Throwable $e) {
            $this->logger->error('[SecurityBase] Could not record alert channel failure: ' . $e->getMessage());
        }
    }
}
