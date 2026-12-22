<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model\Config\Source;

use Magento\Framework\Data\OptionSourceInterface;
use SamJUK\SecurityBase\Model\Severity as SeverityModel;

/**
 * Severity level options for admin configuration
 */
class Severity implements OptionSourceInterface
{
    /**
     * @inheritdoc
     */
    public function toOptionArray(): array
    {
        $options = [];
        foreach (SeverityModel::getAll() as $severity) {
            $options[] = [
                'value' => $severity,
                'label' => __($severity),
            ];
        }
        return $options;
    }
}
