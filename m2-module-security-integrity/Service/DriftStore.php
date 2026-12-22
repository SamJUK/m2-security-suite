<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

use Magento\Framework\App\ResourceConnection;

class DriftStore
{
    public const TABLE = 'samjuk_security_integrity_drift';

    public const STATUS_OPEN = 'open';
    public const STATUS_ACKNOWLEDGED = 'acknowledged';

    public const SOURCE_MANIFEST = 'manifest';
    public const SOURCE_TRIPWIRE = 'tripwire';
    public const SOURCE_PACKAGE = 'package';

    public const KIND_ADDED = 'added';
    public const KIND_CHANGED = 'changed';
    public const KIND_REMOVED = 'removed';

    public function __construct(
        private readonly ResourceConnection $resource
    ) {
    }

    public function record(
        string $source,
        string $path,
        string $kind,
        string $severity,
        ?string $beforeHash,
        ?string $afterHash,
        ?int $size = null,
        ?int $mtime = null,
        array $detail = []
    ): int {
        $connection = $this->resource->getConnection();
        $connection->insert($this->table(), [
            'source' => $source,
            'path' => $path,
            'kind' => $kind,
            'severity' => $severity,
            'before_hash' => $beforeHash,
            'after_hash' => $afterHash,
            'size' => $size,
            'mtime' => $mtime,
            'detail' => $detail ? json_encode($detail, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) : null,
            'status' => self::STATUS_OPEN,
        ]);
        return (int) $connection->lastInsertId($this->table());
    }

    /**
     * A drift already describes this exact state: open, or (with $includeAcknowledged)
     * acknowledged for sources that have no baseline to move.
     */
    public function exists(
        string $source,
        string $path,
        string $kind,
        ?string $afterHash,
        bool $includeAcknowledged = false,
        ?string $mode = null
    ): bool
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->from($this->table(), ['drift_id', 'kind', 'after_hash', 'detail'])
            ->where('source = ?', $source)
            ->where('path = ?', $path)
            ->limit(1);
        $includeAcknowledged
            ? $select->where('status IN (?)', [self::STATUS_OPEN, self::STATUS_ACKNOWLEDGED])
            : $select->where('status = ?', self::STATUS_OPEN);
        if ($source === self::SOURCE_MANIFEST) {
            $row = $connection->fetchRow($select->order('drift_id DESC'));
            return $row && $row['kind'] === $kind && $row['after_hash'] === $afterHash
                && ($this->hydrate($row)['detail']['after']['mode'] ?? null) === $mode;
        }
        $select->where('kind = ?', $kind);
        $afterHash === null ? $select->where('after_hash IS NULL') : $select->where('after_hash = ?', $afterHash);
        return (bool) $connection->fetchOne($select);
    }

    public function get(int $driftId): ?array
    {
        $connection = $this->resource->getConnection();
        $row = $connection->fetchRow($connection->select()->from($this->table())->where('drift_id = ?', $driftId));
        return $row ? $this->hydrate($row) : null;
    }

    public function acknowledgeOpen(string $source, string $path, string $by, string $note, ?int $driftId = null): int
    {
        $where = ['source = ?' => $source, 'path = ?' => $path, 'status = ?' => self::STATUS_OPEN];
        if ($driftId !== null) {
            $where['drift_id = ?'] = $driftId;
        }
        return $this->resource->getConnection()->update(
            $this->table(),
            [
                'status' => self::STATUS_ACKNOWLEDGED,
                'acknowledged_by' => $by,
                'acknowledged_at' => new \Zend_Db_Expr('CURRENT_TIMESTAMP'),
                'note' => $note,
            ],
            $where
        );
    }

    public function fetch(bool $openOnly, int $limit, ?string $source = null): array
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()->from($this->table())->order('drift_id DESC')->limit($limit);
        if ($openOnly) {
            $select->where('status = ?', self::STATUS_OPEN);
        }
        if ($source !== null) {
            $select->where('source = ?', $source);
        }
        return array_map([$this, 'hydrate'], $connection->fetchAll($select));
    }

    public function countOpen(): int
    {
        $connection = $this->resource->getConnection();
        return (int) $connection->fetchOne(
            $connection->select()->from($this->table(), ['COUNT(*)'])->where('status = ?', self::STATUS_OPEN)
        );
    }

    private function hydrate(array $row): array
    {
        $row['detail'] = $row['detail'] ? (json_decode((string) $row['detail'], true) ?: []) : [];
        return $row;
    }

    private function table(): string
    {
        return $this->resource->getTableName(self::TABLE);
    }
}
