<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Ui\Component\Listing\Column;

use Magento\Framework\Data\OptionSourceInterface;
use SamJUK\SecurityIntegrity\Service\DriftStore;

class StatusOptions implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [
            ['value' => DriftStore::STATUS_OPEN, 'label' => __('Open')],
            ['value' => DriftStore::STATUS_ACKNOWLEDGED, 'label' => __('Acknowledged')],
        ];
    }
}
