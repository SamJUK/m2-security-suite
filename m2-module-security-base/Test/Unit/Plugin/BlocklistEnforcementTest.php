<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Plugin;

use Magento\Framework\App\FrontControllerInterface;
use Magento\Framework\App\Request\Http;
use Magento\Framework\App\State;
use Magento\Framework\Controller\Result\Raw;
use Magento\Framework\Controller\Result\RawFactory;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Plugin\BlocklistEnforcement;
use SamJUK\SecurityBase\Service\BlocklistService;
use SamJUK\SecurityBase\Service\ClientIp;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityBase\Test\Unit\Fake\ArrayCache;

class BlocklistEnforcementTest extends TestCase
{
    private Config&MockObject $config;
    private BlocklistService&MockObject $blocklist;
    private SecurityEventService&MockObject $events;
    private Raw&MockObject $raw;
    private BlocklistEnforcement $plugin;

    protected function setUp(): void
    {
        $this->config = $this->createMock(Config::class);
        $this->config->method('isEnabled')->willReturn(true);
        $this->config->method('isEnforcedInArea')->willReturnCallback(fn ($area) => $area === 'frontend');
        $this->blocklist = $this->createMock(BlocklistService::class);
        $this->events = $this->createMock(SecurityEventService::class);

        $clientIp = $this->createMock(ClientIp::class);
        $clientIp->method('get')->willReturn('203.0.113.5');
        $state = $this->createMock(State::class);
        $state->method('getAreaCode')->willReturn('frontend');

        $this->raw = $this->createMock(Raw::class);
        $this->raw->method('setHttpResponseCode')->willReturnSelf();
        $this->raw->method('setHeader')->willReturnSelf();
        $this->raw->method('setContents')->willReturnSelf();
        $rawFactory = $this->createMock(RawFactory::class);
        $rawFactory->method('create')->willReturn($this->raw);

        $this->plugin = new BlocklistEnforcement(
            $this->config,
            $this->blocklist,
            $clientIp,
            $state,
            $rawFactory,
            new ArrayCache(),
            $this->events,
            $this->createMock(LoggerInterface::class)
        );
    }

    public function testOffNeverLooksUp(): void
    {
        $this->config->method('getEnforceMode')->willReturn(Config::ENFORCE_OFF);
        $this->blocklist->expects($this->never())->method('isIpBlocked');
        $this->assertSame('next', $this->dispatch());
    }

    public function testLogModeRecordsOnceAndLetsTheRequestThrough(): void
    {
        $this->config->method('getEnforceMode')->willReturn(Config::ENFORCE_LOG);
        $this->blocklist->method('isIpBlocked')->willReturn(true);
        $this->events->expects($this->once())->method('low')->with('blocklist.match');

        $this->assertSame('next', $this->dispatch());
        $this->assertSame('next', $this->dispatch());
    }

    public function testBlockModeReturns403(): void
    {
        $this->config->method('getEnforceMode')->willReturn(Config::ENFORCE_BLOCK);
        $this->blocklist->method('isIpBlocked')->willReturn(true);
        $this->raw->expects($this->once())->method('setHttpResponseCode')->with(403);

        $this->assertSame($this->raw, $this->dispatch());
    }

    public function testUnlistedOrAllowlistedPasses(): void
    {
        $this->config->method('getEnforceMode')->willReturn(Config::ENFORCE_BLOCK);
        $this->blocklist->method('isIpBlocked')->willReturn(false);
        $this->assertSame('next', $this->dispatch());
    }

    public function testLookupFaultFailsOpen(): void
    {
        $this->config->method('getEnforceMode')->willReturn(Config::ENFORCE_BLOCK);
        $this->blocklist->method('isIpBlocked')->willThrowException(new \RuntimeException('db down'));
        $this->assertSame('next', $this->dispatch());
    }

    private function dispatch(): mixed
    {
        return $this->plugin->aroundDispatch(
            $this->createMock(FrontControllerInterface::class),
            fn () => 'next',
            $this->createMock(Http::class)
        );
    }
}
