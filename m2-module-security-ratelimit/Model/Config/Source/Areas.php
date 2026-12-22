<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Model\Config\Source;

use Magento\Framework\App\Area;
use Magento\Framework\Data\OptionSourceInterface;

class Areas implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [
            ['value' => Area::AREA_FRONTEND, 'label' => __('Storefront')],
            ['value' => Area::AREA_WEBAPI_REST, 'label' => __('REST')],
            ['value' => Area::AREA_GRAPHQL, 'label' => __('GraphQL')],
        ];
    }
}
