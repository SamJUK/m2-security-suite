<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

use Magento\Framework\App\ResourceConnection;

class ManifestStore
{
    public const TABLE = 'samjuk_security_integrity_manifest';

    private const BATCH = 500;

    public function __construct(
        private readonly ResourceConnection $resource
    ) {
    }

    /** @return array<string, array{hash: string, size: int, mode: string}> */
    public function all(): array
    {
        $connection = $this->resource->getConnection();
        $manifest = [];
        foreach ($connection->fetchAll($connection->select()->from($this->table(), ['path', 'hash', 'size', 'mode'])) as $row) {
            $manifest[(string) $row['path']] = ['hash' => (string) $row['hash'], 'size' => (int) $row['size'], 'mode' => (string) $row['mode']];
        }
        return $manifest;
    }

    public function getEntry(string $path): ?array
    {
        $connection = $this->resource->getConnection();
        return $connection->fetchRow(
            $connection->select()->from($this->table(), ['hash', 'mode'])->where('path = ?', $path)
        ) ?: null;
    }

    /**
     * @param array<string, array{hash: string, size: int, mode: string}> $entries path => entry
     * @param string[]|null $scope paths to drop first; null replaces the whole manifest
     */
    public function replace(array $entries, ?array $scope = null): void
    {
        $connection = $this->resource->getConnection();
        $table = $this->table();
        $connection->beginTransaction();
        try {
            if ($scope === null) {
                $connection->delete($table);
            } else {
                foreach (array_chunk(array_values(array_unique(array_merge($scope, array_keys($entries)))), self::BATCH) as $chunk) {
                    $connection->delete($table, ['path IN (?)' => $chunk]);
                }
            }
            $now = gmdate('Y-m-d H:i:s');
            $rows = [];
            foreach ($entries as $path => $entry) {
                $rows[] = ['path' => $path, 'hash' => $entry['hash'], 'size' => $entry['size'], 'mode' => $entry['mode'], 'created_at' => $now];
                if (count($rows) === self::BATCH) {
                    $connection->insertMultiple($table, $rows);
                    $rows = [];
                }
            }
            if ($rows) {
                $connection->insertMultiple($table, $rows);
            }
            $connection->commit();
        } catch (\Throwable $e) {
            $connection->rollBack();
            throw $e;
        }
    }

    private function table(): string
    {
        return $this->resource->getTableName(self::TABLE);
    }
}
