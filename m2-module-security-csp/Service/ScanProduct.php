<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Service;

use Magento\Catalog\Api\ProductRepositoryInterface;
use Magento\Catalog\Model\Product\Attribute\Source\Status;
use Magento\Catalog\Model\Product\Type;
use Magento\Catalog\Model\Product\Visibility;
use Magento\Catalog\Model\ResourceModel\Product\CollectionFactory;
use SamJUK\SecurityCsp\Model\Config;

class ScanProduct
{
    public function __construct(
        private readonly Config $config,
        private readonly ProductRepositoryInterface $productRepository,
        private readonly CollectionFactory $collectionFactory
    ) {
    }

    public function getId(int $storeId): ?int
    {
        $sku = $this->config->getScanProductSku();
        if ($sku !== '') {
            try {
                return (int) $this->productRepository->get($sku, false, $storeId)->getId();
            } catch (\Throwable) {
                return null;
            }
        }

        $collection = $this->collectionFactory->create()
            ->addStoreFilter($storeId)
            ->addAttributeToFilter('type_id', Type::TYPE_SIMPLE)
            ->addAttributeToFilter('status', Status::STATUS_ENABLED)
            ->addAttributeToFilter('visibility', ['in' => [Visibility::VISIBILITY_IN_CATALOG, Visibility::VISIBILITY_IN_SEARCH, Visibility::VISIBILITY_BOTH]])
            ->addAttributeToFilter('required_options', 0)
            ->joinField('is_in_stock', 'cataloginventory_stock_item', 'is_in_stock', 'product_id=entity_id', '{{table}}.stock_id=1', 'inner')
            ->addFieldToFilter('is_in_stock', 1)
            ->setOrder('entity_id', 'ASC')
            ->setPageSize(1);
        $id = $collection->getFirstItem()->getId();
        return $id ? (int) $id : null;
    }
}
