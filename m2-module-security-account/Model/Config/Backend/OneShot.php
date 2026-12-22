<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Model\Config\Backend;

use Magento\Framework\App\Config\Value;

/**
 * A confirmation that applies to the save it is submitted with and is never stored as Yes.
 */
class OneShot extends Value
{
    public function beforeSave()
    {
        $this->setValue('0');
        return parent::beforeSave();
    }
}
