<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model\ResourceModel\AllowlistEntry;

use Magento\Framework\Model\ResourceModel\Db\Collection\AbstractCollection;
use SamJUK\SecurityBase\Model\AllowlistEntry;
use SamJUK\SecurityBase\Model\ResourceModel\AllowlistEntry as AllowlistEntryResource;

class Collection extends AbstractCollection
{
    protected $_idFieldName = 'allowlist_id';

    protected function _construct(): void
    {
        $this->_init(AllowlistEntry::class, AllowlistEntryResource::class);
    }
}
