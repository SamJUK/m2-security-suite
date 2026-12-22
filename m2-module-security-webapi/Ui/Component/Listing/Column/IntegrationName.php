<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Ui\Component\Listing\Column;

use Magento\Framework\View\Element\UiComponent\ContextInterface;
use Magento\Framework\View\Element\UiComponentFactory;
use Magento\Integration\Model\ResourceModel\Integration\CollectionFactory;
use Magento\Ui\Component\Listing\Columns\Column;

/**
 * Rendered with the default text cell, so integration names are never interpreted as HTML.
 */
class IntegrationName extends Column
{
    public function __construct(
        ContextInterface $context,
        UiComponentFactory $uiComponentFactory,
        private readonly CollectionFactory $integrationCollectionFactory,
        array $components = [],
        array $data = []
    ) {
        parent::__construct($context, $uiComponentFactory, $components, $data);
    }

    public function prepareDataSource(array $dataSource): array
    {
        $items = $dataSource['data']['items'] ?? [];
        if ($items === []) {
            return $dataSource;
        }

        $names = [];
        foreach ($this->integrationCollectionFactory->create() as $integration) {
            $names[(int) $integration->getId()] = (string) $integration->getName();
        }

        $field = $this->getData('name');
        foreach ($dataSource['data']['items'] as &$item) {
            $id = $item['integration_id'] ?? null;
            $item[$field] = $id === null || $id === ''
                ? (string) __('Every integration')
                : ($names[(int) $id] ?? (string) __('Deleted integration')) . ' (#' . (int) $id . ')';
        }

        return $dataSource;
    }
}
