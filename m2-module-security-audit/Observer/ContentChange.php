<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Observer;

use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Magento\Framework\Model\AbstractModel;
use SamJUK\SecurityAudit\Provider\CmsBlockProvider;
use SamJUK\SecurityAudit\Provider\CmsPageProvider;
use SamJUK\SecurityAudit\Service\ChangeRecorder;

/**
 * cms_block_*, cms_page_* and widget_widget_instance_* save/delete events
 * (Block/Page/Instance::$_eventPrefix). CMS saves go through the EntityManager, whose
 * observers call the model's beforeSave()/afterSave(), after the store links are written.
 */
class ContentChange implements ObserverInterface
{
    private const TYPES = [
        'cms_block' => CmsBlockProvider::TYPE,
        'cms_page' => CmsPageProvider::TYPE,
    ];

    public function __construct(
        private readonly ChangeRecorder $recorder
    ) {
    }

    public function execute(Observer $observer): void
    {
        $object = $observer->getEvent()->getData('data_object');
        if (!$object instanceof AbstractModel || !$object->getId()) {
            return;
        }
        $name = (string) $observer->getEvent()->getName();
        $phase = str_ends_with($name, '_before') ? ChangeRecorder::BEFORE : ChangeRecorder::AFTER;
        $prefix = (string) preg_replace('/_(save|delete)_(before|after)$/', '', $name);

        if ($prefix === 'widget_widget_instance') {
            $this->recorder->widget($phase, (int) $object->getId());
        } elseif (isset(self::TYPES[$prefix])) {
            $this->recorder->entity($phase, self::TYPES[$prefix], (int) $object->getId());
        }
    }
}
