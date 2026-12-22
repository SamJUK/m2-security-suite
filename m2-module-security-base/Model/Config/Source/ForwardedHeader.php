<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;
use SamJUK\SecurityBase\Service\ClientIp;

class ForwardedHeader implements OptionSourceInterface
{
    public function toOptionArray(): array
    {
        $options = [['value' => ClientIp::HEADER_NONE, 'label' => __('None (use the socket address)')]];
        foreach (array_keys(ClientIp::HEADERS) as $header) {
            $options[] = ['value' => $header, 'label' => $header];
        }
        return $options;
    }
}
