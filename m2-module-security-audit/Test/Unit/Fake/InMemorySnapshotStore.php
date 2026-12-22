<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Test\Unit\Fake;

use SamJUK\SecurityAudit\Service\Canonical;
use SamJUK\SecurityAudit\Service\SnapshotStore;
use SamJUK\SecurityAudit\Service\StateHasher;

class InMemorySnapshotStore extends SnapshotStore
{
    public array $rows = [];

    public function __construct(
        private readonly StateHasher $keyed
    ) {
    }

    public function load(string $type, array $entityIds = []): array
    {
        $rows = $this->rows[$type] ?? [];
        return $entityIds ? array_intersect_key($rows, array_flip(array_map('strval', $entityIds))) : $rows;
    }

    public function save(string $type, string $entityId, array $canonical, ?string $expectedHash, ?array $actor): void
    {
        $this->rows[$type][$entityId] = [
            'snapshot' => Canonical::normalise($canonical),
            'snapshot_hash' => $this->keyed->hash($canonical),
            'expected_hash' => $expectedHash,
            'actor' => $actor,
        ];
    }

    public function setExpected(string $type, string $entityId, ?string $expectedHash, ?array $actor): void
    {
        $this->rows[$type][$entityId]['expected_hash'] = $expectedHash;
        $this->rows[$type][$entityId]['actor'] = $actor;
    }

    public function delete(string $type, string $entityId): void
    {
        unset($this->rows[$type][$entityId]);
    }

    public function replaceType(string $type, iterable $snapshots): int
    {
        $this->rows[$type] = [];
        foreach ($snapshots as $id => $canonical) {
            $this->save($type, (string) $id, $canonical, null, null);
        }
        return count($this->rows[$type]);
    }
}
