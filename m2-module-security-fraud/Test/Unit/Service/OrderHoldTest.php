<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Test\Unit\Service;

use Magento\Sales\Api\OrderRepositoryInterface;
use Magento\Sales\Model\Order;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityFraud\Model\AttemptRecord;
use SamJUK\SecurityFraud\Model\Config;
use SamJUK\SecurityFraud\Service\EventLogger;
use SamJUK\SecurityFraud\Service\OrderHold;
use SamJUK\SecurityFraud\Service\RequestContext;
use SamJUK\SecurityFraud\Service\Trips;
use SamJUK\SecurityFraud\Test\Unit\Fake\ArrayConfig;
use SamJUK\SecurityFraud\Test\Unit\Fake\MemoryCache;
use SamJUK\SecurityBase\Test\Unit\Fake\NoJitter;

class OrderHoldTest extends TestCase
{
    private const NOW = 1790000000;

    public function testFlaggedOrderIsHeldAndSavedThroughTheRepository(): void
    {
        $trips = new Trips(new MemoryCache());
        $trips->record(Trips::IP, '203.0.113.10', 'fraud.cardtest.ip', self::NOW - 600, 3600);
        $trips->record(Trips::QUOTE, '42', 'fraud.signature.match', self::NOW - 5, 3600);
        $trips->record(Trips::EMAIL, 'hash-a', 'fraud.cardtest.email', self::NOW - 4000, 7200);

        $order = $this->order(true);
        $order->expects($this->once())->method('hold');
        $order->expects($this->once())->method('addCommentToStatusHistory')
            ->with($this->callback(fn ($comment) => str_contains((string) $comment, 'fraud.cardtest.ip (ip), fraud.signature.match (quote)')));
        $repository = $this->createMock(OrderRepositoryInterface::class);
        $repository->expects($this->once())->method('save')->with($order);
        $events = $this->createMock(EventLogger::class);
        $events->expects($this->once())->method('log')->with('HIGH', 'fraud.order.held');

        $this->hold(['samjuk_security_fraud/hold/enabled' => 1], $trips, $repository, $events)->apply($order, $this->attempt());
    }

    public function testNothingHappensWhenDisabledUnflaggedAdminOrUnholdable(): void
    {
        $flagged = new Trips(new MemoryCache());
        $flagged->record(Trips::IP, '203.0.113.10', 'fraud.velocity.ip', self::NOW - 5, 3600);
        $repository = $this->createMock(OrderRepositoryInterface::class);
        $repository->expects($this->never())->method('save');
        $enabled = ['samjuk_security_fraud/hold/enabled' => 1];

        $this->hold([], $flagged, $repository)->apply($this->order(true), $this->attempt());
        $this->hold($enabled, new Trips(new MemoryCache()), $repository)->apply($this->order(true), $this->attempt());
        $this->hold($enabled, $flagged, $repository)->apply($this->order(true), $this->attempt('admin'));
        $this->hold($enabled, $flagged, $repository)->apply($this->order(false), $this->attempt());
    }

    public function testHoldWindowExcludesExpiredTripsAndAllowlistedIpStillChecksQuote(): void
    {
        $trips = new Trips(new MemoryCache());
        $trips->record(Trips::IP, '203.0.113.10', 'fraud.velocity.ip', self::NOW - 1, 3600);
        $trips->record(Trips::EMAIL, 'hash-a', 'fraud.cardtest.email', self::NOW - 60, 3600);
        $trips->record(Trips::QUOTE, '42', 'fraud.cardtest.quote', self::NOW - 59, 3600);
        $context = $this->createStub(RequestContext::class);
        $context->method('isAllowlisted')->willReturn(true);
        $hold = new OrderHold(
            new Config(new ArrayConfig(['samjuk_security_fraud/hold/lookback' => 60]), new NoJitter()),
            $trips,
            $context,
            $this->createStub(OrderRepositoryInterface::class),
            $this->createStub(EventLogger::class)
        );
        self::assertSame(['fraud.cardtest.quote (quote)'], $hold->reasons($this->attempt()));
    }

    private function hold(array $config, Trips $trips, OrderRepositoryInterface $repository, ?EventLogger $events = null): OrderHold
    {
        $context = $this->createMock(RequestContext::class);
        $context->method('isAllowlisted')->willReturn(false);

        return new OrderHold(new Config(new ArrayConfig($config), new NoJitter()), $trips, $context, $repository, $events ?? $this->createMock(EventLogger::class));
    }

    private function order(bool $canHold): Order
    {
        $order = $this->getMockBuilder(Order::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['canHold', 'hold', 'addCommentToStatusHistory', 'getIncrementId', 'getEntityId'])
            ->getMock();
        $order->method('canHold')->willReturn($canHold);
        $order->method('getIncrementId')->willReturn('000000026');
        return $order;
    }

    private function attempt(string $channel = 'rest'): AttemptRecord
    {
        return new AttemptRecord(42, null, null, 'hash-a', 'example.com', '203.0.113.10', '203.0.113.0/24', null, 'checkmo', 10.0, 'USD', $channel, self::NOW, true);
    }
}
