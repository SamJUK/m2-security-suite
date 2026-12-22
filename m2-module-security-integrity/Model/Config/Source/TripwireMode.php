<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;
use SamJUK\SecurityIntegrity\Model\Config;

class TripwireMode implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [
            ['value' => Config::MODE_OFF, 'label' => __('Off')],
            ['value' => Config::MODE_LOG, 'label' => __('Log only')],
            ['value' => Config::MODE_QUARANTINE, 'label' => __('Quarantine (move the file out of the web root)')],
        ];
    }
}
