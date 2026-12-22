<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Setup\Patch\Data;

use Magento\Framework\Setup\Patch\DataPatchInterface;
use SamJUK\SecurityBase\Model\ResourceModel\SecurityEvent as SecurityEventResource;

class InitialiseEventChainHead implements DataPatchInterface
{
    public function __construct(
        private readonly SecurityEventResource $resource
    ) {
    }

    public function apply(): self
    {
        if ($this->resource->getChainHead() === null) {
            $this->resource->initialiseChainHead();
        }
        return $this;
    }

    public static function getDependencies(): array
    {
        return [BackfillEventHashChain::class];
    }

    public function getAliases(): array
    {
        return [];
    }
}
