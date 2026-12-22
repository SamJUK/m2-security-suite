<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Test\Unit\Service;

use Magento\Catalog\Api\ProductRepositoryInterface;
use Magento\Catalog\Model\ResourceModel\Product\Collection;
use Magento\Catalog\Model\ResourceModel\Product\CollectionFactory;
use Magento\Framework\DataObject;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityCsp\Service\ScanProduct;
use SamJUK\SecurityCsp\Test\Unit\ConfigStub;

class ScanProductTest extends TestCase
{
    use ConfigStub;

    public function testFallbackFiltersProductsByTheScannedStore(): void
    {
        $collection = $this->createMock(Collection::class);
        foreach (['setStoreId', 'addAttributeToFilter', 'joinField', 'addFieldToFilter', 'setOrder', 'setPageSize'] as $method) {
            $collection->method($method)->willReturnSelf();
        }
        $collection->expects($this->once())->method('addStoreFilter')->with(2)->willReturnSelf();
        $collection->method('getFirstItem')->willReturn(new DataObject(['id' => 17]));
        $factory = $this->createMock(CollectionFactory::class);
        $factory->method('create')->willReturn($collection);
        $scanner = new ScanProduct($this->config(), $this->createMock(ProductRepositoryInterface::class), $factory);
        $this->assertSame(17, $scanner->getId(2));
    }
}
