<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model;

use Magento\Framework\App\Request\DataPersistorInterface;
use Magento\Ui\DataProvider\AbstractDataProvider;
use SamJUK\SecurityBase\Model\ResourceModel\AllowlistEntry\CollectionFactory;

class AllowlistDataProvider extends AbstractDataProvider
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
        foreach ($this->collection->getItems() as $entry) {
            $this->loadedData[$entry->getId()] = $entry->getData();
        }

        $persisted = $this->dataPersistor->get('security_allowlist');
        if (!empty($persisted)) {
            $entry = $this->collection->getNewEmptyItem();
            $entry->setData($persisted);
            $this->loadedData[$entry->getId()] = $entry->getData();
            $this->dataPersistor->clear('security_allowlist');
        }

        return $this->loadedData;
    }
}
