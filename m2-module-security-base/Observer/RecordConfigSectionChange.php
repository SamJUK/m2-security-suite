<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Observer;

use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use SamJUK\SecurityBase\Service\SelfWatch\ConfigChangeRecorder;

/**
 * Bound to admin_system_config_changed_section_<id> for every suite section (etc/events.xml).
 */
class RecordConfigSectionChange implements ObserverInterface
{
    public function __construct(
        private readonly ConfigChangeRecorder $recorder
    ) {
    }

    public function execute(Observer $observer): void
    {
        $name = (string) $observer->getEvent()->getName();
        $section = str_replace('admin_system_config_changed_section_', '', $name);
        $paths = array_values(array_filter(
            (array) $observer->getEvent()->getData('changed_paths'),
            fn ($path) => ConfigChangeRecorder::isSuitePath((string) $path)
        ));

        $this->recorder->recordSection($section, $paths);
    }
}
