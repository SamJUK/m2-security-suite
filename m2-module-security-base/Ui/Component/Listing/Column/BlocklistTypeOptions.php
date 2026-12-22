<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Ui\Component\Listing\Column;

use Magento\Framework\Data\OptionSourceInterface;
use SamJUK\SecurityBase\Api\Data\BlocklistEntryInterface;

class BlocklistTypeOptions implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        return [
            ['value' => BlocklistEntryInterface::TYPE_IP, 'label' => __('IP Address')],
            ['value' => BlocklistEntryInterface::TYPE_USER_AGENT, 'label' => __('User Agent')],
            ['value' => BlocklistEntryInterface::TYPE_EMAIL_DOMAIN, 'label' => __('Email Domain')],
            ['value' => BlocklistEntryInterface::TYPE_ADDRESS_HASH, 'label' => __('Address Hash')],
        ];
    }
}
