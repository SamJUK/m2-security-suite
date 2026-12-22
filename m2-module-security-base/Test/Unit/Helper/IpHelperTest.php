<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Helper;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Helper\IpHelper;
use SamJUK\SecurityBase\Service\ClientIp;

class IpHelperTest extends TestCase
{
    public function testGetClientIpDelegatesToResolver(): void
    {
        $clientIp = $this->createMock(ClientIp::class);
        $clientIp->method('get')->willReturn('203.0.113.7');

        $this->assertSame('203.0.113.7', (new IpHelper($clientIp))->getClientIp());
    }

    public function testCidrAndReservedHelpers(): void
    {
        $helper = new IpHelper($this->createMock(ClientIp::class));

        $this->assertTrue($helper->inCidr('10.1.2.3', '10.0.0.0/8'));
        $this->assertTrue($helper->isPrivateOrReserved('192.168.0.10'));
        $this->assertFalse($helper->isPrivateOrReserved('8.8.8.8'));
    }
}
