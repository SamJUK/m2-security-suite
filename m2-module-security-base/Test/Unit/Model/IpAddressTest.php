<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Model;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\IpAddress;

class IpAddressTest extends TestCase
{
    public function testCanonicalise(): void
    {
        $this->assertSame('2001:db8::1', IpAddress::canonicalise('2001:0DB8:0000::0001'));
        $this->assertSame('192.0.2.1', IpAddress::canonicalise('::ffff:192.0.2.1'));
        $this->assertSame('192.0.2.1', IpAddress::canonicalise(' 192.0.2.1 '));
        $this->assertNull(IpAddress::canonicalise('999.1.1.1'));
        $this->assertNull(IpAddress::canonicalise(''));
        $this->assertNull(IpAddress::canonicalise(null));
    }

    /**
     * @dataProvider cidrProvider
     */
    public function testInCidr(string $ip, string $cidr, bool $expected): void
    {
        $this->assertSame($expected, IpAddress::inCidr($ip, $cidr));
    }

    public static function cidrProvider(): array
    {
        return [
            ['10.1.2.3', '10.0.0.0/8', true],
            ['11.0.0.1', '10.0.0.0/8', false],
            ['100.127.255.255', '100.64.0.0/10', true],
            ['100.128.0.0', '100.64.0.0/10', false],
            ['192.0.2.1', '192.0.2.1', true],
            ['192.0.2.1', '0.0.0.0/0', true],
            ['2001:db8::1', '2001:db8::/32', true],
            ['2001:db9::1', '2001:db8::/32', false],
            ['2001:db8:0:0:1::1', '2001:db8::/64', true],
            ['2001:db8:0:1::1', '2001:db8::/64', false],
            ['::ffff:10.0.0.1', '10.0.0.0/8', true],
            ['10.0.0.1', '::ffff:10.0.0.0/104', true],
            ['10.0.0.1', '2001:db8::/32', false],
            ['10.0.0.1', '10.0.0.0/33', false],
            ['junk', '10.0.0.0/8', false],
        ];
    }

    public function testPrivateOrReserved(): void
    {
        foreach (['127.0.0.1', '10.0.0.1', '172.31.0.1', '192.168.1.1', '169.254.1.1', '100.64.0.1', '::1', 'fd00::1', 'fe80::1', '0.0.0.0', 'junk'] as $ip) {
            $this->assertTrue(IpAddress::isPrivateOrReserved($ip), $ip);
        }
        foreach (['8.8.8.8', '172.32.0.1', '2606:4700::1111'] as $ip) {
            $this->assertFalse(IpAddress::isPrivateOrReserved($ip), $ip);
        }
    }

    public function testNetworkAndParseList(): void
    {
        $this->assertSame('2001:db8:1:2::/64', IpAddress::network('2001:db8:1:2:3:4:5:6', 64));
        $this->assertSame('10.0.0.0/8', IpAddress::canonicaliseCidr('10.9.9.9/8'));
        $this->assertSame(
            ['10.0.0.0/8', '203.0.113.7', '2001:db8::/32'],
            IpAddress::parseList("10.0.0.0/8\n203.0.113.7, bogus 2001:DB8::/32\n10.0.0.0/8")
        );
    }
}
