<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;
use Magento\Integration\Model\ResourceModel\Integration\CollectionFactory;

class Integration implements OptionSourceInterface
{
    public function __construct(
        private readonly CollectionFactory $collectionFactory
    ) {
    }

    public function toOptionArray(): array
    {
        $options = [['value' => '', 'label' => __('Every integration')]];
        foreach ($this->collectionFactory->create()->setOrder('name', 'ASC') as $integration) {
            $options[] = [
                'value' => (int) $integration->getId(),
                'label' => sprintf('%s (#%d)', $integration->getName(), $integration->getId()),
            ];
        }
        return $options;
    }
}
