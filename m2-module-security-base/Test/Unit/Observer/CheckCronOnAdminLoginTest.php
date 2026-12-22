<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Observer;

use Magento\Framework\Event;
use Magento\Framework\Event\Observer;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Observer\CheckCronOnAdminLogin;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityBase\Service\SelfWatch\Heartbeat;
use SamJUK\SecurityBase\Test\Unit\Fake\ArrayCache;

class CheckCronOnAdminLoginTest extends TestCase
{
    public function testStaleHeartbeatRaisesHighOncePerDay(): void
    {
        $events = $this->createMock(SecurityEventService::class);
        $events->expects($this->once())->method('high')->with('suite.cron.stale');

        $observer = $this->observer(true, $events);
        $observer->execute($this->loginEvent(true));
        $observer->execute($this->loginEvent(true));
    }

    public function testFreshHeartbeatOrFailedLoginDoesNothing(): void
    {
        $events = $this->createMock(SecurityEventService::class);
        $events->expects($this->never())->method('high');

        $this->observer(false, $events)->execute($this->loginEvent(true));
        $this->observer(true, $events)->execute($this->loginEvent(false));
    }

    private function observer(bool $stale, SecurityEventService $events): CheckCronOnAdminLogin
    {
        $config = $this->createMock(Config::class);
        $config->method('isEnabled')->willReturn(true);
        $heartbeat = $this->createMock(Heartbeat::class);
        $heartbeat->method('isStale')->willReturn($stale);
        $heartbeat->method('lastRun')->willReturn(time() - 10000);

        return new CheckCronOnAdminLogin($config, $heartbeat, new ArrayCache(), $events, $this->createMock(LoggerInterface::class));
    }

    private function loginEvent(bool $result): Observer
    {
        return new Observer(['event' => new Event(['result' => $result])]);
    }
}
