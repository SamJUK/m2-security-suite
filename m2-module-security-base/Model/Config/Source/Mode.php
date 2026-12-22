<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;

/**
 * The three modes every suite control offers. Log records and lets the request through.
 */
class Mode implements OptionSourceInterface
{
    public const OFF = 'off';
    public const LOG = 'log';
    public const BLOCK = 'block';

    public function toOptionArray(): array
    {
        return [
            ['value' => self::OFF, 'label' => __('Off')],
            ['value' => self::LOG, 'label' => __('Log')],
            ['value' => self::BLOCK, 'label' => __('Block')],
        ];
    }
}
