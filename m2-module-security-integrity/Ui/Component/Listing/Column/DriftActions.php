<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Ui\Component\Listing\Column;

use Magento\Framework\UrlInterface;
use Magento\Framework\View\Element\UiComponent\ContextInterface;
use Magento\Framework\View\Element\UiComponentFactory;
use Magento\Ui\Component\Listing\Columns\Column;
use SamJUK\SecurityIntegrity\Service\DriftStore;

class DriftActions extends Column
{
    public function __construct(
        ContextInterface $context,
        UiComponentFactory $uiComponentFactory,
        private readonly UrlInterface $urlBuilder,
        array $components = [],
        array $data = []
    ) {
        parent::__construct($context, $uiComponentFactory, $components, $data);
    }

    public function prepareDataSource(array $dataSource): array
    {
        foreach ($dataSource['data']['items'] ?? [] as $index => $item) {
            $open = ($item['status'] ?? null) === DriftStore::STATUS_OPEN;
            $dataSource['data']['items'][$index][$this->getData('name')] = [
                'view' => [
                    'href' => $this->urlBuilder->getUrl('samjuk_security/integrity_drift/view', ['drift_id' => (int) $item['drift_id']]),
                    'label' => $open ? __('Review / Acknowledge') : __('View'),
                ],
            ];
        }
        return $dataSource;
    }
}
