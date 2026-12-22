<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Test\Unit\Fake;

use SamJUK\SecurityAudit\Api\SnapshotProviderInterface;

class ArrayProvider implements SnapshotProviderInterface
{
    public function __construct(
        public array $rows = [],
        private readonly string $type = 'thing'
    ) {
    }

    public function getType(): string
    {
        return $this->type;
    }

    public function snapshot(array $entityIds = []): iterable
    {
        foreach ($this->rows as $id => $row) {
            if (!$entityIds || in_array((string) $id, $entityIds, true)) {
                yield (string) $id => $row;
            }
        }
    }

    public function describe(array $canonical): string
    {
        return 'Thing ' . ($canonical['name'] ?? '?');
    }
}
