<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service;

use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Api\Data\SecurityEventInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\ResourceModel\AlertQueue;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\Alert\ChannelInterface;
use SamJUK\SecurityBase\Service\Alert\ChannelPool;
use SamJUK\SecurityBase\Service\Alert\DiscordFileChanges;
use SamJUK\SecurityBase\Service\Alert\DiscordMessage;
use SamJUK\SecurityBase\Service\Alert\Dispatcher;
use SamJUK\SecurityBase\Service\Alert\EventSnapshot;
use SamJUK\SecurityBase\Service\Alert\JsonlExporter;
use SamJUK\SecurityBase\Service\Alert\Throttle;

/**
 * Decides and enqueues; never talks to the network on the request path except for CRITICAL
 * alerts when critical_sync is on (3s connect / 5s total). samjuk_security_alert_dispatch sends the rest.
 */
class AlertService
{
    private ?DiscordFileChanges $fileChanges = null;

    public function __construct(
        private readonly Config $config,
        private readonly ChannelPool $channels,
        private readonly Throttle $throttle,
        private readonly AlertQueue $queue,
        private readonly Dispatcher $dispatcher,
        private readonly JsonlExporter $jsonl,
        private readonly LoggerInterface $logger
    ) {
    }

    public function groupDiscordFileChanges(callable $scan): array
    {
        try {
            $channel = $this->channels->get('slack');
            $group = $channel && $this->config->isEnabled() && $channel->isEnabled()
                && DiscordMessage::endpoint((string) $this->config->getSlackWebhookUrl()) !== null;
        } catch (\Throwable $e) {
            $this->logger->error('[SecurityBase] Discord configuration unavailable: ' . $e->getMessage());
            $group = false;
        }
        if (!$group) {
            return $scan();
        }

        $previous = $this->fileChanges;
        $batch = new DiscordFileChanges();
        $this->fileChanges = $batch;
        try {
            return $scan($batch);
        } finally {
            $this->fileChanges = $previous;
            try {
                $summary = $batch->summary();
                if ($summary !== null) {
                    $this->route($channel, $summary);
                }
            } catch (\Throwable $e) {
                $this->logger->error('[SecurityBase] Discord file alert failed: ' . $e->getMessage());
            }
        }
    }

    public function processEvent(SecurityEventInterface $event): void
    {
        $snapshot = EventSnapshot::fromEvent($event);

        if ($this->jsonl->isEnabled()) {
            try {
                $this->jsonl->write($snapshot);
            } catch (\Throwable $e) {
                $this->logger->error('[SecurityBase] JSONL export failed: ' . $e->getMessage());
            }
        }

        foreach ($this->channels->all() as $channel) {
            try {
                if ($channel->getCode() === 'slack' && $this->fileChanges?->collect($snapshot)) {
                    continue;
                }
                $this->route($channel, $snapshot);
            } catch (\Throwable $e) {
                $this->logger->error(sprintf('[SecurityBase] %s alert failed: %s', $channel->getCode(), $e->getMessage()));
            }
        }
    }

    /**
     * @return int|null queue id, or null when the channel is off, below threshold, a duplicate or capped
     */
    public function route(ChannelInterface $channel, array $event): ?int
    {
        $severity = (string) $event['severity'];
        if (!$channel->isEnabled()
            || Severity::getWeight($severity) < Severity::getWeight($channel->getSeverityThreshold())
            || $this->throttle->isDuplicate($channel->getCode(), $event)
        ) {
            return null;
        }

        $critical = $severity === Severity::CRITICAL;
        if (!$critical && !$this->throttle->reserve($channel->getCode())) {
            $this->throttle->recordSuppressed($channel->getCode(), $event);
            return null;
        }

        $queueId = $this->queue->enqueue($event['event_id'], $channel->getCode(), $channel->buildPayload($event));

        if ($critical && $channel->supportsSyncDelivery() && $this->config->isCriticalSyncEnabled()) {
            $this->dispatcher->deliver($queueId);
        }

        return $queueId;
    }
}
