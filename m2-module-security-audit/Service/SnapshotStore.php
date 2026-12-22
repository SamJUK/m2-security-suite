<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Service;

use Magento\Framework\App\ResourceConnection;

class SnapshotStore
{
    public const TABLE = 'samjuk_security_audit_snapshot';

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly StateHasher $hasher
    ) {
    }

    /**
     * @param string[] $entityIds empty for every entity of the type
     * @return array<string, array{snapshot: array, snapshot_hash: string, expected_hash: ?string, actor: ?array}>
     */
    public function load(string $type, array $entityIds = []): array
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->from($this->resource->getTableName(self::TABLE), ['entity_id', 'snapshot', 'snapshot_hash', 'expected_hash', 'actor'])
            ->where('entity_type = ?', $type);
        if ($entityIds) {
            $select->where('entity_id IN (?)', array_map('strval', $entityIds));
        }

        $rows = [];
        foreach ($connection->fetchAll($select) as $row) {
            $rows[(string) $row['entity_id']] = [
                'snapshot' => Canonical::decode($row['snapshot']) ?? [],
                'snapshot_hash' => (string) $row['snapshot_hash'],
                'expected_hash' => $row['expected_hash'],
                'actor' => Canonical::decode($row['actor']),
            ];
        }
        return $rows;
    }

    public function save(string $type, string $entityId, array $canonical, ?string $expectedHash, ?array $actor): void
    {
        $this->resource->getConnection()->insertOnDuplicate(
            $this->resource->getTableName(self::TABLE),
            [
                'entity_type' => $type,
                'entity_id' => $entityId,
                'snapshot' => Canonical::encode($canonical),
                'snapshot_hash' => $this->hasher->hash($canonical),
                'expected_hash' => $expectedHash,
                'actor' => $actor ? Canonical::encode($actor) : null,
            ],
            ['snapshot', 'snapshot_hash', 'expected_hash', 'actor']
        );
    }

    public function setExpected(string $type, string $entityId, ?string $expectedHash, ?array $actor): void
    {
        $connection = $this->resource->getConnection();
        $connection->update(
            $this->resource->getTableName(self::TABLE),
            ['expected_hash' => $expectedHash, 'actor' => $actor ? Canonical::encode($actor) : null],
            ['entity_type = ?' => $type, 'entity_id = ?' => $entityId]
        );
    }

    public function delete(string $type, string $entityId): void
    {
        $this->resource->getConnection()->delete(
            $this->resource->getTableName(self::TABLE),
            ['entity_type = ?' => $type, 'entity_id = ?' => $entityId]
        );
    }

    /**
     * @param iterable<string, array> $snapshots
     */
    public function replaceType(string $type, iterable $snapshots): int
    {
        $connection = $this->resource->getConnection();
        $table = $this->resource->getTableName(self::TABLE);
        $count = 0;
        $connection->beginTransaction();
        try {
            $connection->delete($table, ['entity_type = ?' => $type]);
            foreach ($snapshots as $entityId => $canonical) {
                $connection->insert($table, [
                    'entity_type' => $type,
                    'entity_id' => (string) $entityId,
                    'snapshot' => Canonical::encode($canonical),
                    'snapshot_hash' => $this->hasher->hash($canonical),
                ]);
                $count++;
            }
            $connection->commit();
        } catch (\Throwable $e) {
            $connection->rollBack();
            throw $e;
        }
        return $count;
    }
}
