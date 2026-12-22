<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\ResourceModel\AllowlistEntry as AllowlistEntryResource;
use SamJUK\SecurityBase\Service\Allowlist;
use SamJUK\SecurityBase\Service\ListCache;
use SamJUK\SecurityBase\Service\SearchEngineVerifier;
use SamJUK\SecurityBase\Test\Unit\Fake\ArrayCache;

class AllowlistTest extends TestCase
{
    public function testMatchReasons(): void
    {
        $config = $this->createMock(Config::class);
        $config->method('getTrustedProxies')->willReturn(['198.51.100.0/24']);
        $config->method('getAdminIps')->willReturn(['203.0.113.7']);
        $config->method('isSearchEngineVerificationEnabled')->willReturn(true);

        $resource = $this->createMock(AllowlistEntryResource::class);
        $resource->expects($this->once())->method('getActiveValues')->willReturn(['2001:db8::/32']);

        $verifier = $this->createMock(SearchEngineVerifier::class);
        $verifier->method('isVerified')->willReturnCallback(fn ($ip) => $ip === '66.249.66.1');

        $allowlist = new Allowlist($config, $resource, new ListCache(new ArrayCache()), $verifier);

        $this->assertSame(Allowlist::REASON_RESERVED, $allowlist->match('127.0.0.1'));
        $this->assertSame(Allowlist::REASON_RESERVED, $allowlist->match('100.64.1.1'));
        $this->assertSame(Allowlist::REASON_TRUSTED_PROXY, $allowlist->match('198.51.100.9'));
        $this->assertSame(Allowlist::REASON_ADMIN_IP, $allowlist->match('203.0.113.7'));
        $this->assertSame(Allowlist::REASON_ALLOWLIST, $allowlist->match('2001:db8::5'));
        $this->assertSame(Allowlist::REASON_SEARCH_ENGINE, $allowlist->match('66.249.66.1', 'Googlebot/2.1'));
        $this->assertNull($allowlist->match('66.249.66.2', 'Googlebot/2.1'));
        $this->assertNull($allowlist->match('8.8.8.8'));
    }
}
