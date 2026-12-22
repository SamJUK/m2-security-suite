<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Model\ResourceModel\IntegrationAllowedIp;

use Magento\Framework\Model\ResourceModel\Db\Collection\AbstractCollection;
use SamJUK\SecurityWebapi\Model\IntegrationAllowedIp;
use SamJUK\SecurityWebapi\Model\ResourceModel\IntegrationAllowedIp as Resource;

class Collection extends AbstractCollection
{
    protected $_idFieldName = 'rule_id';

    protected function _construct(): void
    {
        $this->_init(IntegrationAllowedIp::class, Resource::class);
    }
}
