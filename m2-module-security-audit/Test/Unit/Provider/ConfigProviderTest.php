<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Test\Unit\Provider;

use Magento\Framework\App\ResourceConnection;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityAudit\Model\Config;
use SamJUK\SecurityAudit\Provider\ConfigProvider;
use SamJUK\SecurityAudit\Service\SecretHasher;

class ConfigProviderTest extends TestCase
{
    public static function paths(): array
    {
        return [
            'head includes' => ['design/head/includes', true],
            'any payment method' => ['payment/checkmo/active', true],
            'copy_to on any email' => ['sales_email/order/copy_to', true],
            'copy_to pattern is anchored' => ['sales_email/order/copy_to_extra', false],
            'suite kill switch' => ['samjuk_security/general/enabled', true],
            'suite sub-section' => ['samjuk_security_webapi/inspector/rule_php_code', true],
            'case-insensitive like MySQL' => ['Design/Head/Includes', true],
            'unwatched' => ['catalog/seo/product_url_suffix', false],
            'extra pattern from config' => ['catalog/seo/category_url_suffix', true],
        ];
    }

    #[DataProvider('paths')]
    public function testWatches(string $path, bool $expected): void
    {
        $config = $this->createMock(Config::class);
        $config->method('getExtraConfigPatterns')->willReturn(['catalog/seo/category_%']);
        $provider = new ConfigProvider(
            $this->createMock(ResourceConnection::class),
            $this->createMock(SecretHasher::class),
            $config,
            ['design/head/%', 'payment/%', 'sales_email/%/copy_to', 'samjuk_security%']
        );

        $this->assertSame($expected, $provider->watches($path));
    }

    public function testEntityIdKeysOnScopeNotConfigId(): void
    {
        $this->assertSame('stores|1|design/head/includes', ConfigProvider::entityId('stores', '1', 'design/head/includes'));
    }
}
