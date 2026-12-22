<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Observer;

use Magento\Framework\App\Config\Value;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use SamJUK\SecurityAudit\Service\ChangeRecorder;

/**
 * config_data_{save,delete}_{before,after} (Value::$_eventPrefix = 'config_data'): admin config
 * saves, design configuration and bin/magento config:set all save through Value models.
 */
class ConfigValueChange implements ObserverInterface
{
    public function __construct(
        private readonly ChangeRecorder $recorder
    ) {
    }

    public function execute(Observer $observer): void
    {
        $value = $observer->getEvent()->getData('config_data');
        if (!$value instanceof Value || !$value->getPath()) {
            return;
        }
        $phase = str_ends_with((string) $observer->getEvent()->getName(), '_before') ? ChangeRecorder::BEFORE : ChangeRecorder::AFTER;
        $this->recorder->config($phase, (string) ($value->getScope() ?: 'default'), $value->getScopeId(), (string) $value->getPath());
    }
}
