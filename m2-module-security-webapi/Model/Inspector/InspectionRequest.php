<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Model\Inspector;

class InspectionRequest
{
    /**
     * @param array<string, string> $headers
     */
    public function __construct(
        public readonly string $method,
        public readonly string $path,
        public readonly string $body,
        public readonly string $contentType,
        public readonly string $queryString,
        public readonly array $headers,
        public readonly bool $anonymous
    ) {
    }
}
