<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Service;

use Magento\Framework\App\ResourceConnection;

class DriftStore
{
    public const TABLE = 'samjuk_security_audit_drift';

    public const STATUS_OPEN = 'open';
    public const STATUS_ACKNOWLEDGED = 'acknowledged';
    public const STATUS_EXPECTED = 'expected';

    public const KIND_ADDED = 'added';
    public const KIND_CHANGED = 'changed';
    public const KIND_REMOVED = 'removed';

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly StateHasher $hasher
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
        $connection = $this->resource->getConnection();
        $connection->insert($this->table(), [
            'entity_type' => $type,
            'entity_id' => $entityId,
            'kind' => $kind,
            'snapshot_before' => $before !== null ? Canonical::encode($before) : null,
            'snapshot_after' => $after !== null ? Canonical::encode($after) : null,
            'diff' => Canonical::encode($diff),
            'after_hash' => $this->hasher->hash($after),
            'actor' => $actor ? Canonical::encode($actor) : null,
            'status' => $status,
        ]);
        return (int) $connection->lastInsertId($this->table());
    }

    /**
     * @param string[] $entityIds empty for every entity of the type
     * @return array<string, array> entity id => newest open drift
     */
    public function latestOpen(string $type, array $entityIds = []): array
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->from($this->table(), ['drift_id', 'entity_id', 'after_hash', 'snapshot_after'])
            ->where('entity_type = ?', $type)
            ->where('status = ?', self::STATUS_OPEN)
            ->order('drift_id');
        if ($entityIds) {
            $select->where('entity_id IN (?)', array_map('strval', $entityIds));
        }

        $latest = [];
        foreach ($connection->fetchAll($select) as $row) {
            $row['snapshot_after'] = Canonical::decode($row['snapshot_after']);
            $latest[(string) $row['entity_id']] = $row;
        }
        return $latest;
    }

    public function get(int $driftId): ?array
    {
        $connection = $this->resource->getConnection();
        $row = $connection->fetchRow(
            $connection->select()->from($this->table())->where('drift_id = ?', $driftId)
        );
        return $row ? $this->hydrate($row) : null;
    }

    public function acknowledgeOpen(string $type, string $entityId, string $username, string $note): int
    {
        return $this->resource->getConnection()->update(
            $this->table(),
            [
                'status' => self::STATUS_ACKNOWLEDGED,
                'acknowledged_by' => $username,
                'acknowledged_at' => new \Zend_Db_Expr('CURRENT_TIMESTAMP'),
                'note' => $note,
            ],
            ['entity_type = ?' => $type, 'entity_id = ?' => $entityId, 'status = ?' => self::STATUS_OPEN]
        );
    }

    public function fetch(bool $openOnly, int $limit, ?string $type = null): array
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->from($this->table())
            ->order('drift_id DESC')
            ->limit($limit);
        if ($openOnly) {
            $select->where('status = ?', self::STATUS_OPEN);
        }
        if ($type !== null) {
            $select->where('entity_type = ?', $type);
        }
        return array_map([$this, 'hydrate'], $connection->fetchAll($select));
    }

    private function hydrate(array $row): array
    {
        foreach (['snapshot_before', 'snapshot_after', 'diff', 'actor'] as $column) {
            $row[$column] = Canonical::decode($row[$column]);
        }
        return $row;
    }

    private function table(): string
    {
        return $this->resource->getTableName(self::TABLE);
    }
}
