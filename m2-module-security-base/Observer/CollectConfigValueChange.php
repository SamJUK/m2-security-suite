<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Observer;

use Magento\Config\Model\Config\Backend\Encrypted;
use Magento\Framework\App\Config\Value;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use SamJUK\SecurityBase\Service\SelfWatch\ConfigChangeRecorder;

class CollectConfigValueChange implements ObserverInterface
{
    public function __construct(
        private readonly ConfigChangeRecorder $recorder
    ) {
    }

    public function execute(Observer $observer): void
    {
        $value = $observer->getEvent()->getData('config_data');
        if (!$value instanceof Value || !ConfigChangeRecorder::isSuitePath((string) $value->getPath())) {
            return;
        }

        $deleted = $observer->getEvent()->getName() === 'config_data_delete_after';
        if (!$deleted && !$value->isValueChanged()) {
            return;
        }

        $this->recorder->collect(
            (string) $value->getPath(),
            $value->getOldValue(),
            $deleted ? null : $value->getValue(),
            $value instanceof Encrypted
        );
    }
}
