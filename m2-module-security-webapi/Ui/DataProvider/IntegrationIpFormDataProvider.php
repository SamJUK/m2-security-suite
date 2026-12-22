<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Ui\DataProvider;

use Magento\Ui\DataProvider\AbstractDataProvider;
use SamJUK\SecurityWebapi\Model\ResourceModel\IntegrationAllowedIp\CollectionFactory;

class IntegrationIpFormDataProvider extends AbstractDataProvider
{
    public function __construct(
        string $name,
        string $primaryFieldName,
        string $requestFieldName,
        CollectionFactory $collectionFactory,
        array $meta = [],
        array $data = []
    ) {
        $this->collection = $collectionFactory->create();
        parent::__construct($name, $primaryFieldName, $requestFieldName, $meta, $data);
    }

    public function getData(): array
    {
        $data = [];
        foreach ($this->collection->getItems() as $item) {
            $data[$item->getId()] = $item->getData();
        }
        return $data;
    }
}
