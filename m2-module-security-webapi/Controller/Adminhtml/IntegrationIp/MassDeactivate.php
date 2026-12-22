<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Controller\Adminhtml\IntegrationIp;

use SamJUK\SecurityWebapi\Model\IntegrationAllowedIp;

class MassDeactivate extends AbstractMassAction
{
    protected function apply(IntegrationAllowedIp $rule): void
    {
        $this->resource->save($rule->setData('is_active', 0));
    }
}
