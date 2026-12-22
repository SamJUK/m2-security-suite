<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Test\Unit\Observer;

use Magento\Framework\Event;
use Magento\Framework\Event\Observer;
use Magento\Sales\Api\Data\OrderInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use SamJUK\SecurityFraud\Model\AttemptRecord;
use SamJUK\SecurityFraud\Observer\SubmitAfter;
use SamJUK\SecurityFraud\Service\AttemptLog;
use SamJUK\SecurityFraud\Service\Guard;
use SamJUK\SecurityFraud\Service\OrderHold;

class SubmitAfterTest extends TestCase
{
    public function testOnlyPersistedMultishippingOrdersAreRecordedAndConsideredForHold(): void
    {
        $failed = $this->createMock(OrderInterface::class);
        $failed->method('getIncrementId')->willReturn('000001');
        $placed = $this->createMock(OrderInterface::class);
        $placed->method('getEntityId')->willReturn(42);
        $attempt = $this->createMock(AttemptRecord::class);
        $log = $this->createMock(AttemptLog::class);
        $log->expects($this->once())->method('placed')->with($this->identicalTo($placed))->willReturn($attempt);
        $hold = $this->createMock(OrderHold::class);
        $hold->expects($this->once())->method('apply')->with($this->identicalTo($placed), $attempt);

        $observer = new SubmitAfter($log, $hold, new Guard(new NullLogger()));
        $observer->execute(new Observer(['event' => new Event(['orders' => [$failed, $placed]])]));
    }
}
