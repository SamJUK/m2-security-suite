<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Test\Unit\Service;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Config as BaseConfig;
use SamJUK\SecurityRatelimit\Cron\RobotsCheck;
use SamJUK\SecurityRatelimit\Service\TokenSigner;

class TokenSignerTest extends TestCase
{
    public function testTokenIsBoundToIpAndInstallSecret(): void
    {
        $signer = $this->signer('secret-a');
        $token = $signer->issue('203.0.113.7');

        $this->assertTrue($signer->verify($token, '203.0.113.7'));
        $this->assertFalse($signer->verify($token, '203.0.113.8'));
        $this->assertFalse($this->signer('secret-b')->verify($token, '203.0.113.7'));
        $this->assertFalse($signer->verify('1', '203.0.113.7'));
        $this->assertFalse($signer->verify((time() - 90000) . '.' . str_repeat('a', 64), '203.0.113.7'));
    }

    public function testCookieNameIsPerInstall(): void
    {
        $name = $this->signer('secret-a')->cookieName();
        $this->assertMatchesRegularExpression('/^c[0-9a-f]{9}$/', $name);
        $this->assertSame($name, $this->signer('secret-a')->cookieName());
        $this->assertNotSame($name, $this->signer('secret-b')->cookieName());
    }

    public function testRobotsLineDetection(): void
    {
        $this->assertTrue(RobotsCheck::hasDisallow("User-agent: *\nDisallow: /3f9c2a7be41d0c55\n", '3f9c2a7be41d0c55'));
        $this->assertTrue(RobotsCheck::hasDisallow("User-agent: *\r\ndisallow: /3f9c2a7be41d0c55/\r\n", '3f9c2a7be41d0c55'));
        $this->assertFalse(RobotsCheck::hasDisallow("Disallow: /3f9c2a7be41d0c55-other\n", '3f9c2a7be41d0c55'));
        $this->assertFalse(RobotsCheck::hasDisallow("# Disallow: /3f9c2a7be41d0c55\n", '3f9c2a7be41d0c55'));
    }

    private function signer(string $secret): TokenSigner
    {
        $config = $this->createMock(BaseConfig::class);
        $config->method('getInstallSecret')->willReturn($secret);
        return new TokenSigner($config);
    }
}
