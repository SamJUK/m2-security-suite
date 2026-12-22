<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;
use SamJUK\SecurityRatelimit\Model\Config;

class Mode implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [
            ['value' => Config::MODE_LOG, 'label' => __('Log')],
            ['value' => Config::MODE_BLOCK, 'label' => __('Block')],
        ];
    }
}
