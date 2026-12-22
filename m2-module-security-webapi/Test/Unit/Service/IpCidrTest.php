<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Test\Unit\Service;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityWebapi\Service\IpCidr;

class IpCidrTest extends TestCase
{
    public static function cidrs(): array
    {
        return [
            'ipv4' => ['203.0.113.7', '203.0.113.7'],
            'ipv4 network normalised' => ['203.0.113.77/24', '203.0.113.0/24'],
            'ipv6 compressed' => ['2001:0db8:0000:0000:0000:0000:0000:0001', '2001:db8::1'],
            'ipv6 network' => ['2001:db8:abcd::/48', '2001:db8:abcd::/48'],
            'mapped ipv6 address' => ['::ffff:203.0.113.7', '203.0.113.7'],
            'mapped ipv6 network' => ['::ffff:203.0.113.0/120', '203.0.113.0/24'],
            'whitespace' => ['  10.0.0.0/8 ', '10.0.0.0/8'],
            'wildcard' => ['10.0.0.*', null],
            'space before prefix' => ['1.2.3.4 /24', null],
            'prefix too long' => ['10.0.0.0/33', null],
            'negative prefix' => ['10.0.0.0/-1', null],
            'mapped prefix too short' => ['::ffff:10.0.0.0/64', null],
            'hostname' => ['example.com', null],
        ];
    }

    #[DataProvider('cidrs')]
    public function testNormaliseCidr(string $input, ?string $expected): void
    {
        $this->assertSame($expected, (new IpCidr())->normaliseCidr($input));
    }

    public function testMatches(): void
    {
        $ipCidr = new IpCidr();

        $this->assertTrue($ipCidr->matches('203.0.113.99', '203.0.113.0/24'));
        $this->assertFalse($ipCidr->matches('203.0.114.1', '203.0.113.0/24'));
        $this->assertTrue($ipCidr->matches('::ffff:203.0.113.99', '203.0.113.0/24'), 'dual-stack proxies send mapped addresses');
        $this->assertTrue($ipCidr->matches('203.0.113.7', '203.0.113.7'));
        $this->assertFalse($ipCidr->matches('203.0.113.8', '203.0.113.7'));
        $this->assertTrue($ipCidr->matches('2001:db8:abcd:12::1', '2001:db8:abcd::/48'));
        $this->assertFalse($ipCidr->matches('2001:db8:abce::1', '2001:db8:abcd::/48'));
        $this->assertFalse($ipCidr->matches('203.0.113.7', '2001:db8::/32'));
        $this->assertTrue($ipCidr->matches('198.51.100.1', '0.0.0.0/0'));
        $this->assertFalse($ipCidr->matches('not-an-ip', '0.0.0.0/0'));
    }
}
