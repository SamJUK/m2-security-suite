<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Model;

use Magento\Framework\Model\AbstractModel;
use SamJUK\SecurityWebapi\Model\ResourceModel\IntegrationAllowedIp as Resource;

class IntegrationAllowedIp extends AbstractModel
{
    protected function _construct(): void
    {
        $this->_init(Resource::class);
    }
}
