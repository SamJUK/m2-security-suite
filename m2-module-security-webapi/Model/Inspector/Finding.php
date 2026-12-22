<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Model\Inspector;

class Finding
{
    public function __construct(
        public readonly string $rule,
        public readonly string $mode,
        public readonly string $snippet
    ) {
    }
}
