<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Test\Unit\Model;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityRatelimit\Test\Unit\ConfigStub;

class ConfigTest extends TestCase
{
    use ConfigStub;

    #[DataProvider('costs')]
    public function testCostLookup(string $key, float $expected): void
    {
        $this->assertSame($expected, $this->config()->getCostFor($key));
    }

    public static function costs(): array
    {
        return [
            'entry written in mixed case' => ['customer/account/createpost', 1.0],
            'controller-level entry covers its actions' => ['catalogsearch/result/index', 5.0],
            'REST prefix covers the resource path' => ['rest/v1/guest-carts/abc/payment-information', 2.0],
            'zero exempts' => ['customer/section/load', 0.0],
            'unknown route pays the default' => ['catalog/category/view', 1.0],
            'segment boundary, not substring' => ['catalogsearch/resultx/index', 1.0],
            'graphql' => ['graphql', 3.0],
        ];
    }

    public function testLongestEntryWins(): void
    {
        $config = $this->config(['samjuk_security_ratelimit/costs/cost_map' => "checkout=2\ncheckout/cart/add=4"]);
        $this->assertSame(4.0, $config->getCostFor('checkout/cart/add'));
        $this->assertSame(2.0, $config->getCostFor('checkout/cart/index'));
    }

    public function testBlockingIsPerAreaAndNeverInLogMode(): void
    {
        $this->assertFalse($this->config()->isBlockingIn('frontend'));
        $block = $this->config(['samjuk_security_ratelimit/general/mode' => 'block']);
        $this->assertTrue($block->isBlockingIn('frontend'));
        $this->assertFalse($block->isBlockingIn('graphql'));
        $this->assertFalse($block->isBlockingIn('webapi_rest'));
    }

    public function testHoneypotSlugMustLookRandom(): void
    {
        $this->assertSame('3f9c2a7be41d0c55', $this->config(['samjuk_security_ratelimit/honeypot/slug' => '/3F9C2A7BE41D0C55/'])->getHoneypotSlug());
        $this->assertSame('', $this->config(['samjuk_security_ratelimit/honeypot/slug' => '../admin'])->getHoneypotSlug());
        $this->assertSame('', $this->config(['samjuk_security_ratelimit/honeypot/slug' => 'short'])->getHoneypotSlug());
    }

    public function testEmptySlugIsDerivedFromTheInstallSecret(): void
    {
        $slug = $this->config()->getHoneypotSlug();
        $this->assertMatchesRegularExpression('/^[0-9a-f]{16}$/', $slug);
        $this->assertSame(substr(hash_hmac('sha256', 'samjuk-ratelimit-honeypot-v1', 'install-secret'), 0, 16), $slug);
        $this->assertSame($slug, $this->config(['samjuk_security_ratelimit/honeypot/slug' => ''])->getHoneypotSlug());
    }
}
