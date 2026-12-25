<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Api;

interface DeploymentActionInterface
{
    /** @return string[] Paths updated in this release. */
    public function apply(): array;
}
