<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Test\Unit\Service;

use Magento\Store\Model\Store;
use Magento\Store\Model\StoreManagerInterface;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Service\ContentSignatures;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityCsp\Model\Config;
use SamJUK\SecurityCsp\Model\ResourceModel\PageBaseline;
use SamJUK\SecurityCsp\Model\ResourceModel\Script;
use SamJUK\SecurityCsp\Service\PageFetcher;
use SamJUK\SecurityCsp\Service\PageParser;
use SamJUK\SecurityCsp\Service\PageScanner;
use SamJUK\SecurityCsp\Service\ScanProduct;
use SamJUK\SecurityCsp\Service\StoreHosts;

class PageScannerTest extends TestCase
{
    public function testTrailingSlashSuccessDoesNotHideFailedRedirect(): void
    {
        $config = $this->createStub(Config::class);
        $config->method('getScanPaths')->willReturn(['checkout', 'checkout/', 'checkout']);
        $stores = $this->createStub(StoreManagerInterface::class);
        $store = $this->createStub(Store::class);
        $store->method('getBaseUrl')->willReturn('https://example.test/');
        $stores->method('getDefaultStoreView')->willReturn($store);
        $fetcher = $this->createStub(PageFetcher::class);
        $response = ['cookies' => [], 'headers' => [], 'body' => '', 'error' => null];
        $fetcher->method('request')->willReturn(['status' => 301] + $response, ['status' => 200] + $response);
        $scanner = new PageScanner(
            $config,
            $stores,
            $this->createStub(StoreHosts::class),
            $this->createStub(ScanProduct::class),
            $fetcher,
            $this->createStub(PageParser::class),
            $this->createStub(ContentSignatures::class),
            $this->createStub(PageBaseline::class),
            $this->createStub(Script::class),
            $this->createStub(SecurityEventService::class)
        );
        self::assertSame(['failed', 'baseline'], array_column($scanner->scan(), 'status'));
    }
}
