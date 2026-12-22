<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service;

use Magento\Framework\App\Request\Http;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Service\ClientIp;

class ClientIpTest extends TestCase
{
    private const PROXIES = ['10.0.0.0/8', '2001:db8:ffff::/48'];

    private ClientIp $clientIp;

    protected function setUp(): void
    {
        $this->clientIp = new ClientIp($this->createMock(Http::class), $this->createMock(Config::class));
    }

    /**
     * @dataProvider resolutionProvider
     */
    public function testResolve(?string $remote, string $header, ?string $value, string $expected): void
    {
        $this->assertSame($expected, $this->clientIp->resolve($remote, $header, $value, self::PROXIES));
    }

    public static function resolutionProvider(): array
    {
        return [
            'no header configured uses socket' => ['198.51.100.9', 'none', '1.2.3.4', '198.51.100.9'],
            'spoofed XFF from untrusted socket is ignored' => ['198.51.100.9', 'X-Forwarded-For', '1.2.3.4', '198.51.100.9'],
            'spoofed single-value header from untrusted socket is ignored' => ['198.51.100.9', 'CF-Connecting-IP', '1.2.3.4', '198.51.100.9'],
            'one trusted proxy' => ['10.0.0.5', 'X-Forwarded-For', '203.0.113.7', '203.0.113.7'],
            'chain through two trusted proxies' => ['10.0.0.5', 'X-Forwarded-For', '203.0.113.7, 10.1.1.1', '203.0.113.7'],
            'client-supplied leftmost entry is skipped' => ['10.0.0.5', 'X-Forwarded-For', '6.6.6.6, 203.0.113.7, 10.1.1.1', '203.0.113.7'],
            'all hops trusted returns the furthest' => ['10.0.0.5', 'X-Forwarded-For', '10.2.2.2, 10.1.1.1', '10.2.2.2'],
            'garbage header falls back to socket' => ['10.0.0.5', 'X-Forwarded-For', 'not-an-ip', '10.0.0.5'],
            'garbage beyond the trusted chain stops at nearest trusted hop' => ['10.0.0.5', 'X-Forwarded-For', '<script>, 10.1.1.1', '10.1.1.1'],
            'empty header uses socket' => ['10.0.0.5', 'X-Forwarded-For', '  ', '10.0.0.5'],
            'single-value header from trusted proxy' => ['10.0.0.5', 'CF-Connecting-IP', '203.0.113.7', '203.0.113.7'],
            'garbage single-value header falls back' => ['10.0.0.5', 'True-Client-IP', 'x', '10.0.0.5'],
            'ipv6 client via ipv6 proxy is canonicalised' => ['2001:db8:ffff::1', 'X-Forwarded-For', '2001:DB8:0:0:0:0:0:ABCD', '2001:db8::abcd'],
            'mapped ipv4 client collapses to ipv4' => ['10.0.0.5', 'X-Forwarded-For', '::ffff:203.0.113.7', '203.0.113.7'],
            'mapped ipv4 socket is matched against ipv4 proxies' => ['::ffff:10.0.0.5', 'X-Forwarded-For', '203.0.113.7', '203.0.113.7'],
            'port suffix is stripped' => ['10.0.0.5', 'X-Forwarded-For', '203.0.113.7:51234', '203.0.113.7'],
            'unknown socket never returns empty' => [null, 'none', null, '0.0.0.0'],
            'garbage socket never returns false' => ['bogus', 'X-Forwarded-For', '1.2.3.4', '0.0.0.0'],
        ];
    }

    public function testGetReadsConfiguredHeaderFromRequest(): void
    {
        $request = $this->createMock(Http::class);
        $request->method('getServer')->willReturnMap([
            ['REMOTE_ADDR', null, '10.0.0.5'],
            ['HTTP_X_FORWARDED_FOR', null, '6.6.6.6, 203.0.113.7'],
        ]);
        $config = $this->createMock(Config::class);
        $config->method('getForwardedHeader')->willReturn('X-Forwarded-For');
        $config->method('getTrustedProxies')->willReturn(['10.0.0.0/8']);

        $this->assertSame('203.0.113.7', (new ClientIp($request, $config))->get());
    }
}
