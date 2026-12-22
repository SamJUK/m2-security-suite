<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service\Alert;

use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\ResourceModel\AlertQueue;
use SamJUK\SecurityBase\Service\Alert\ChannelPool;
use SamJUK\SecurityBase\Service\Alert\Dispatcher;
use SamJUK\SecurityBase\Service\Alert\Throttle;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityBase\Test\Unit\Fake\ArrayCache;
use SamJUK\SecurityBase\Test\Unit\Fake\FakeChannel;

class DispatcherTest extends TestCase
{
    private AlertQueue&MockObject $queue;
    private SecurityEventService&MockObject $events;
    private FakeChannel $channel;
    private Dispatcher $dispatcher;
    private bool $enabled = true;
    private Throttle $throttle;

    protected function setUp(): void
    {
        $this->queue = $this->createMock(AlertQueue::class);
        $this->events = $this->createMock(SecurityEventService::class);
        $this->channel = new FakeChannel('fake');
        $config = $this->createStub(Config::class);
        $config->method('isEnabled')->willReturnCallback(fn () => $this->enabled);
        $this->throttle = $this->createMock(Throttle::class);
        $this->dispatcher = new Dispatcher(
            $this->queue,
            new ChannelPool([$this->channel]),
            $this->throttle,
            new ArrayCache(),
            $this->events,
            $this->createMock(LoggerInterface::class),
            $config
        );
    }

    public function testMasterSwitchPausesQueueAndDigestsUntilReenabled(): void
    {
        $this->queue->method('getDueIds')->willReturn([7]);
        $this->queue->expects(self::once())->method('claim')->willReturn($this->row(1));
        $this->throttle->expects(self::once())->method('collectClosedWindows')->willReturn([]);
        $this->enabled = false;
        self::assertSame(0, $this->dispatcher->run()['sent']);
        self::assertSame('skipped', $this->dispatcher->deliver(7));
        self::assertSame([], $this->channel->sent);

        $this->enabled = true;
        self::assertSame(1, $this->dispatcher->run()['sent']);
        self::assertCount(1, $this->channel->sent);
    }

    public function testSuccessMarksSent(): void
    {
        $this->queue->method('claim')->willReturn($this->row(1));
        $this->queue->expects($this->once())->method('markSent')->with(7);

        $this->assertSame('sent', $this->dispatcher->deliver(7));
        $this->assertCount(1, $this->channel->sent);
    }

    public function testRetryIsCancelledAfterChannelIsDisabled(): void
    {
        $this->queue->method('claim')->willReturn($this->row(2));
        $this->channel->enabled = false;
        $this->queue->expects($this->once())->method('markCancelled')->with(7);
        $this->assertSame('skipped', $this->dispatcher->deliver(7));
        $this->assertSame([], $this->channel->sent);
    }

    public function testFailureBacksOffThenFailsAndReportsOncePerHour(): void
    {
        $this->channel->failWith = new \RuntimeException('HTTP 503');

        $this->queue->method('claim')->willReturnOnConsecutiveCalls($this->row(1), $this->row(3), $this->row(4), $this->row(4));
        $this->queue->expects($this->exactly(2))->method('markRetry')
            ->willReturnCallback(fn ($id, $delay) => $this->assertContains($delay, [60, 900]));
        $this->queue->expects($this->exactly(2))->method('markFailed');
        $this->events->expects($this->once())->method('high')->with('alert.channel.failed');

        $this->assertSame('retry', $this->dispatcher->deliver(7));
        $this->assertSame('retry', $this->dispatcher->deliver(7));
        $this->assertSame('failed', $this->dispatcher->deliver(7));
        $this->assertSame('failed', $this->dispatcher->deliver(8));
    }

    public function testLostClaimIsSkipped(): void
    {
        $this->queue->method('claim')->willReturn(null);
        $this->assertSame('skipped', $this->dispatcher->deliver(7));
    }

    private function row(int $attempts): array
    {
        return ['queue_id' => 7, 'channel' => 'fake', 'payload' => '{"event_type":"x"}', 'attempts' => $attempts];
    }
}
