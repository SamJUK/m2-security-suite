<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model;

use Magento\Framework\App\Request\DataPersistorInterface;
use Magento\Ui\DataProvider\AbstractDataProvider;
use SamJUK\SecurityBase\Model\ResourceModel\BlocklistEntry\CollectionFactory;

class BlocklistDataProvider extends AbstractDataProvider
{
    private ?array $loadedData = null;

    public function __construct(
        string $name,
        string $primaryFieldName,
        string $requestFieldName,
        CollectionFactory $collectionFactory,
        private readonly DataPersistorInterface $dataPersistor,
        array $meta = [],
        array $data = []
    ) {
        $this->collection = $collectionFactory->create();
        parent::__construct($name, $primaryFieldName, $requestFieldName, $meta, $data);
    }

    public function getData(): array
    {
        if ($this->loadedData !== null) {
            return $this->loadedData;
        }

        $this->loadedData = [];
        $items = $this->collection->getItems();

        foreach ($items as $entry) {
            $this->loadedData[$entry->getId()] = $entry->getData();
        }

        $data = $this->dataPersistor->get('security_blocklist');
        if (!empty($data)) {
            $entry = $this->collection->getNewEmptyItem();
            $entry->setData($data);
            $this->loadedData[$entry->getId()] = $entry->getData();
            $this->dataPersistor->clear('security_blocklist');
        }

        return $this->loadedData;
    }
}
