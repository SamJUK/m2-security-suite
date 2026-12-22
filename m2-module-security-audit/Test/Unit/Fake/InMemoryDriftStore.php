<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Test\Unit\Fake;

use SamJUK\SecurityAudit\Service\DriftStore;
use SamJUK\SecurityAudit\Service\StateHasher;

class InMemoryDriftStore extends DriftStore
{
    public array $rows = [];

    public function __construct(
        private readonly StateHasher $keyed
    ) {
    }

    public function record(
        string $type,
        string $entityId,
        string $kind,
        ?array $before,
        ?array $after,
        array $diff,
        string $status,
        ?array $actor = null
    ): int {
        $id = count($this->rows) + 1;
        $this->rows[$id] = [
            'drift_id' => $id,
            'entity_type' => $type,
            'entity_id' => $entityId,
            'kind' => $kind,
            'snapshot_before' => $before,
            'snapshot_after' => $after,
            'diff' => $diff,
            'after_hash' => $this->keyed->hash($after),
            'actor' => $actor,
            'status' => $status,
            'acknowledged_by' => null,
            'note' => null,
        ];
        return $id;
    }

    public function latestOpen(string $type, array $entityIds = []): array
    {
        $latest = [];
        foreach ($this->open($type) as $row) {
            if (!$entityIds || in_array($row['entity_id'], $entityIds, true)) {
                $latest[$row['entity_id']] = $row;
            }
        }
        return $latest;
    }

    public function get(int $driftId): ?array
    {
        return $this->rows[$driftId] ?? null;
    }

    public function acknowledgeOpen(string $type, string $entityId, string $username, string $note): int
    {
        $closed = 0;
        foreach ($this->rows as $id => $row) {
            if ($row['entity_type'] === $type && $row['entity_id'] === $entityId && $row['status'] === self::STATUS_OPEN) {
                $this->rows[$id] = ['status' => self::STATUS_ACKNOWLEDGED, 'acknowledged_by' => $username, 'note' => $note] + $row;
                $closed++;
            }
        }
        return $closed;
    }

    public function statuses(): array
    {
        return array_column($this->rows, 'status', 'drift_id');
    }

    private function open(string $type): array
    {
        return array_filter(
            $this->rows,
            fn (array $row) => $row['entity_type'] === $type && $row['status'] === self::STATUS_OPEN
        );
    }
}
