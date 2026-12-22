<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model\ResourceModel\SecurityEvent;

use Magento\Framework\Model\ResourceModel\Db\Collection\AbstractCollection;
use SamJUK\SecurityBase\Model\SecurityEvent;
use SamJUK\SecurityBase\Model\ResourceModel\SecurityEvent as SecurityEventResource;

/**
 * Security Event Collection
 */
class Collection extends AbstractCollection
{
    /**
     * @var string
     */
    protected $_idFieldName = 'event_id';

    /**
     * @inheritdoc
     */
    protected function _construct(): void
    {
        $this->_init(SecurityEvent::class, SecurityEventResource::class);
    }
}
