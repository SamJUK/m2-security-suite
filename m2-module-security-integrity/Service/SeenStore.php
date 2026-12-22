<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

use Magento\Framework\App\ResourceConnection;

class SeenStore
{
    public const TABLE = 'samjuk_security_integrity_tripwire_seen';

    public function __construct(
        private readonly ResourceConnection $resource
    ) {
    }

    /** @return array<string, array> path => row */
    public function all(): array
    {
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchAll($connection->select()->from($this->table()));
        return array_column($rows, null, 'path');
    }

    public function get(string $path): ?array
    {
        $connection = $this->resource->getConnection();
        $row = $connection->fetchRow($connection->select()->from($this->table())->where('path = ?', $path));
        return $row ?: null;
    }

    public function insert(array $row): void
    {
        $this->resource->getConnection()->insert($this->table(), $row);
    }

    public function update(string $path, array $row): void
    {
        $this->resource->getConnection()->update($this->table(), $row, ['path = ?' => $path]);
    }

    /** @param string[] $paths */
    public function delete(array $paths): void
    {
        if ($paths) {
            $this->resource->getConnection()->delete($this->table(), ['path IN (?)' => $paths]);
        }
    }

    public function acknowledge(string $path, string $by, string $note): int
    {
        return $this->resource->getConnection()->update(
            $this->table(),
            [
                'acknowledged' => 1,
                'acknowledged_by' => $by,
                'acknowledged_at' => new \Zend_Db_Expr('CURRENT_TIMESTAMP'),
                'note' => $note,
            ],
            ['path = ?' => $path]
        );
    }

    private function table(): string
    {
        return $this->resource->getTableName(self::TABLE);
    }
}
