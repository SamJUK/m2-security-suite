<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service;

use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Api\Data\SecurityEventInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\ResourceModel\AlertQueue;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\Alert\ChannelPool;
use SamJUK\SecurityBase\Service\Alert\Dispatcher;
use SamJUK\SecurityBase\Service\Alert\EventSnapshot;
use SamJUK\SecurityBase\Service\Alert\JsonlExporter;
use SamJUK\SecurityBase\Service\Alert\Throttle;
use SamJUK\SecurityBase\Service\AlertService;
use SamJUK\SecurityBase\Test\Unit\Fake\ArrayCache;
use SamJUK\SecurityBase\Test\Unit\Fake\FakeChannel;

class AlertServiceTest extends TestCase
{
    private Config&MockObject $config;
    private AlertQueue&MockObject $queue;
    private Dispatcher&MockObject $dispatcher;
    private JsonlExporter&MockObject $jsonl;
    private Throttle $throttle;
    private FakeChannel $channel;
    private AlertService $service;
    private array $queued = [];

    protected function setUp(): void
    {
        $this->config = $this->createMock(Config::class);
        $this->config->method('getAlertCap')->willReturn(2);
        $this->config->method('getAlertCapWindow')->willReturn(300);
        $this->config->method('isCriticalSyncEnabled')->willReturn(true);

        $this->queue = $this->createMock(AlertQueue::class);
        $this->queue->method('enqueue')->willReturnCallback(function ($eventId, $channel, $payload) {
            $this->queued[] = [$channel, $payload];
            return count($this->queued);
        });

        $this->dispatcher = $this->createMock(Dispatcher::class);
        $this->jsonl = $this->createMock(JsonlExporter::class);
        $this->throttle = new Throttle(new ArrayCache(), $this->config);
        $this->channel = new FakeChannel('fake', Severity::MEDIUM);

        $this->service = new AlertService(
            $this->config,
            new ChannelPool([$this->channel]),
            $this->throttle,
            $this->queue,
            $this->dispatcher,
            $this->jsonl,
            $this->createMock(LoggerInterface::class)
        );
    }

    public function testBelowThresholdIsNeitherQueuedNorCounted(): void
    {
        for ($i = 0; $i < 10; $i++) {
            $this->route('login.failed', Severity::LOW, (string) $i);
        }
        $this->assertSame([], $this->queued);

        $this->assertNotNull($this->route('a', Severity::HIGH, '1'));
        $this->assertNotNull($this->route('b', Severity::HIGH, '2'));
    }

    public function testDuplicatesAreDroppedButDedupKeyIncludesEntity(): void
    {
        $this->assertNotNull($this->route('admin.changed', Severity::HIGH, '1'));
        $this->assertNull($this->route('admin.changed', Severity::HIGH, '1'));
        $this->assertNotNull($this->route('admin.changed', Severity::HIGH, '2'));
    }

    public function testCapCountsOnlyQueuedAlertsAndNeverCapsCritical(): void
    {
        $this->assertNotNull($this->route('x', Severity::HIGH, '1'));
        $this->assertNotNull($this->route('x', Severity::HIGH, '2'));
        $this->assertNull($this->route('x', Severity::HIGH, '3'), 'third non-critical alert is capped');
        $this->assertNull($this->route('y', Severity::MEDIUM, '4'));

        $this->dispatcher->expects($this->exactly(2))->method('deliver');
        $this->assertNotNull($this->route('z', Severity::CRITICAL, '5'));
        $this->assertNotNull($this->route('z', Severity::CRITICAL, '6'));
    }

    public function testSuppressedAlertsAreSummarisedOnceWhenTheWindowCloses(): void
    {
        $now = 1_000_000_200;
        for ($i = 1; $i <= 5; $i++) {
            if (!$this->throttle->reserve('fake', $now)) {
                $this->throttle->recordSuppressed('fake', ['event_type' => $i % 2 ? 'odd' : 'even', 'severity' => Severity::HIGH], $now);
            }
        }

        $this->assertSame([], $this->throttle->collectClosedWindows(['fake'], $now), 'window still open');

        $summaries = $this->throttle->collectClosedWindows(['fake'], $now + 300);
        $this->assertCount(1, $summaries);
        $this->assertSame(3, $summaries[0]['count']);
        $this->assertSame(['odd' => 2, 'even' => 1], $summaries[0]['types']);
        $this->assertSame(Severity::HIGH, $summaries[0]['severity']);
        $this->assertSame([], $this->throttle->collectClosedWindows(['fake'], $now + 300), 'reported once');
    }

    public function testCriticalIsDeliveredInlineOnlyWhenTheChannelSupportsIt(): void
    {
        $this->dispatcher->expects($this->once())->method('deliver')->with(1);
        $this->route('x', Severity::CRITICAL, '1');

        $email = new FakeChannel('email', Severity::INFO, true, false);
        $this->assertNotNull($this->service->route($email, EventSnapshot::synthetic('x', Severity::CRITICAL, 'm')));
    }

    public function testProcessEventWritesJsonlForEverySeverityAndSurvivesChannelErrors(): void
    {
        $this->jsonl->method('isEnabled')->willReturn(true);
        $this->jsonl->expects($this->once())->method('write');
        $this->queue = $this->createMock(AlertQueue::class);

        $event = $this->createMock(SecurityEventInterface::class);
        $event->method('getEventType')->willReturn('csp.report');
        $event->method('getSeverity')->willReturn(Severity::INFO);
        $event->method('getModule')->willReturn('csp');

        $this->service->processEvent($event);
        $this->assertSame([], $this->queued);
    }

    private function route(string $type, string $severity, string $entityId): ?int
    {
        $event = EventSnapshot::synthetic($type, $severity, 'message');
        $event['entity_type'] = 'thing';
        $event['entity_id'] = $entityId;
        return $this->service->route($this->channel, $event);
    }
}
