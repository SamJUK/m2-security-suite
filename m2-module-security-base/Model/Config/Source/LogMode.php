<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;

/**
 * For detectors with nothing safe to block: off or log.
 */
class LogMode implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [
            ['value' => Mode::OFF, 'label' => __('Off')],
            ['value' => Mode::LOG, 'label' => __('Log')],
        ];
    }
}
