<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Test\Unit\Service;

use Magento\Store\Model\Store;
use Magento\Store\Model\StoreManagerInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityAudit\Model\Config;
use SamJUK\SecurityAudit\Provider\CmsPageProvider;
use SamJUK\SecurityAudit\Service\ContentScanner;
use SamJUK\SecurityBase\Service\ContentSignatures;

final class ContentScannerTest extends TestCase
{
    public function testStoreAndConfiguredHostsAreTrustedAndFindingsRetainTheirSourceField(): void
    {
        $config = $this->createStub(Config::class);
        $config->method('getTrustedHosts')->willReturn(['CDN.example.test']);
        $stores = $this->createStub(StoreManagerInterface::class);
        $store = $this->createStub(Store::class);
        $store->method('getBaseUrl')->willReturn('https://shop.example.test/');
        $stores->method('getStores')->willReturn([$store]);
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::once())->method('error');
        $scanner = new ContentScanner(new ContentSignatures(), $stores, $config, $logger);
        $page = $this->createStub(CmsPageProvider::class);
        $page->method('getContentContext')->willReturn(ContentSignatures::CONTEXT_HTML);
        $page->method('content')->willReturnCallback(static fn ($ids) => match ($ids) {
            ['1'] => [1 => ['content' => '<script src="https://cdn.example.test/local.js"></script>',
                'layout_update_xml' => '<iframe src="https://shop.example.test/help"></iframe>']],
            ['2'] => throw new \RuntimeException('Page unavailable'),
            ['3'] => [3 => ['content' => '<script src="https://external.example.test/one.js"></script>',
                'layout_update_xml' => '<script src="https://external.example.test/two.js"></script>',
                'custom_layout_update_xml' => '<iframe src="https://external.example.test/help"></iframe>']],
        });
        self::assertSame([], $scanner->scan($page, '1'));
        self::assertSame([], $scanner->scan($page, '2'));
        $hits = $scanner->scan($page, '3');
        self::assertSame(['external_script', 'iframe'], array_keys($hits));
        self::assertStringStartsWith('content: ', $hits['external_script']);
        self::assertStringContainsString('one.js', $hits['external_script']);
        self::assertStringStartsWith('custom_layout_update_xml: ', $hits['iframe']);
    }
}
