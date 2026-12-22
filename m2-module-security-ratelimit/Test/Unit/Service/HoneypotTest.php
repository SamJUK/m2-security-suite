<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Test\Unit\Service;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\HTTP\Header;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Service\Allowlist;
use SamJUK\SecurityBase\Service\BlocklistService;
use SamJUK\SecurityBase\Service\ClientIp;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityRatelimit\Model\Config;
use SamJUK\SecurityRatelimit\Service\Honeypot;
use SamJUK\SecurityRatelimit\Service\RateLimiter;
use SamJUK\SecurityRatelimit\Test\Unit\ConfigStub;

class HoneypotTest extends TestCase
{
    use ConfigStub;

    public function testBlockOnlyMarksTheRequestingAddressInBothBackends(): void
    {
        $ip = '2001:db8:1:2::5';
        $client = $this->createMock(ClientIp::class);
        $client->method('get')->willReturn($ip);
        $cache = $this->createMock(CacheInterface::class);
        $cache->method('load')->willReturn(false);
        $limiter = $this->createMock(RateLimiter::class);
        $limiter->expects($this->once())->method('poison')->with('ip:' . $ip, 3600);
        $blocklist = $this->createMock(BlocklistService::class);
        $blocklist->expects($this->once())->method('blockIp')
            ->with($ip, $this->anything(), Config::MODULE, $this->isType('string'), false);

        $honeypot = new Honeypot(
            $this->config(['samjuk_security_ratelimit/general/mode' => Config::MODE_BLOCK]),
            $client,
            $this->createMock(Header::class),
            $this->createMock(Allowlist::class),
            $limiter,
            $blocklist,
            $cache,
            $this->createMock(SecurityEventService::class)
        );
        $honeypot->spring();
    }
}
