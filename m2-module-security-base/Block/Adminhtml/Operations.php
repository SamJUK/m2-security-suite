<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Block\Adminhtml;

use Magento\Backend\Block\Template;
use Magento\Backend\Block\Template\Context;
use SamJUK\SecurityBase\Service\SelfWatch\Operations as Report;

class Operations extends Template
{
    public function __construct(Context $context, private readonly Report $report, array $data = [])
    {
        parent::__construct($context, $data);
    }

    public function report(): array
    {
        return $this->report->report();
    }

    public function can(string $resource): bool
    {
        return $this->_authorization->isAllowed($resource);
    }

    public function settings(string $module = 'Base'): string
    {
        $section = 'samjuk_security' . ($module === 'Base' ? '' : '_' . strtolower($module));
        return $this->getUrl('adminhtml/system_config/edit', ['section' => $section]);
    }

    public function mode(string $mode): \Magento\Framework\Phrase
    {
        return match ($mode) {
            'inactive' => __('Not enabled in Magento'),
            'off' => __('Off'),
            'log' => __('Monitoring'),
            'block' => __('Blocking'),
            'hold' => __('Order holds'),
            'quarantine' => __('Quarantine'),
        };
    }
}
