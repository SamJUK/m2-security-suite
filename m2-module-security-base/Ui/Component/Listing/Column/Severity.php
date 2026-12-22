<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Ui\Component\Listing\Column;

use Magento\Framework\Escaper;
use Magento\Framework\View\Element\UiComponent\ContextInterface;
use Magento\Framework\View\Element\UiComponentFactory;
use Magento\Ui\Component\Listing\Columns\Column;
use SamJUK\SecurityBase\Model\Severity as SeverityModel;

class Severity extends Column
{
    public function __construct(
        ContextInterface $context,
        UiComponentFactory $uiComponentFactory,
        private readonly Escaper $escaper,
        array $components = [],
        array $data = []
    ) {
        parent::__construct($context, $uiComponentFactory, $components, $data);
    }

    public function prepareDataSource(array $dataSource): array
    {
        $name = $this->getData('name');
        foreach ($dataSource['data']['items'] ?? [] as $index => $item) {
            $severity = (string) ($item['severity'] ?? '');
            $dataSource['data']['items'][$index][$name] = SeverityModel::isValid($severity)
                ? sprintf(
                    '<span class="samjuk-security-severity samjuk-security-severity--%s">%s</span>',
                    strtolower($severity),
                    ucfirst(strtolower($severity))
                )
                : $this->escaper->escapeHtml($severity);
        }

        return $dataSource;
    }
}
