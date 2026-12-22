<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Select;
use SamJUK\SecurityBase\Model\Severity;

/**
 * Read side for the events CLI.
 */
class EventQuery
{
    private const TABLE = 'samjuk_security_events';
    private const COLUMNS = [
        'event_id', 'created_at', 'severity', 'module', 'event_type', 'entity_type', 'entity_id',
        'ip_address', 'message', 'event_data', 'event_hash',
    ];

    public function __construct(
        private readonly ResourceConnection $resource
    ) {
    }

    /**
     * @throws \InvalidArgumentException
     */
    public static function filtersFromInput(?string $severity, ?string $type, ?string $module, ?string $since): array
    {
        $filters = [];
        if ($severity !== null) {
            $severity = strtoupper($severity);
            if (!Severity::isValid($severity)) {
                throw new \InvalidArgumentException('Unknown severity. Use one of: ' . implode(', ', Severity::getAll()));
            }
            $filters['severities'] = array_values(array_filter(
                Severity::getAll(),
                fn (string $level) => Severity::getWeight($level) >= Severity::getWeight($severity)
            ));
        }
        if ($type !== null && $type !== '') {
            $filters['type'] = $type;
        }
        if ($module !== null && $module !== '') {
            $filters['module'] = strtolower($module);
        }
        if ($since !== null && $since !== '') {
            $timestamp = strtotime($since);
            if ($timestamp === false) {
                throw new \InvalidArgumentException(sprintf('Cannot parse --since "%s"', $since));
            }
            $filters['since'] = gmdate('Y-m-d H:i:s', $timestamp);
        }
        return $filters;
    }

    public function fetch(array $filters, int $limit): array
    {
        $select = $this->select($filters)->order('event_id DESC')->limit($limit);
        return $this->resource->getConnection()->fetchAll($select);
    }

    public function fetchAfter(int $afterId, array $filters, int $limit = 500): array
    {
        $select = $this->select($filters)->where('event_id > ?', $afterId)->order('event_id ASC')->limit($limit);
        return $this->resource->getConnection()->fetchAll($select);
    }

    public function latestId(): int
    {
        $connection = $this->resource->getConnection();
        return (int) $connection->fetchOne(
            $connection->select()->from($this->resource->getTableName(self::TABLE), ['MAX(event_id)'])
        );
    }

    public static function toLine(array $row): string
    {
        return sprintf(
            '%s  #%-7d %-8s %-16s %-36s %-15s %s',
            $row['created_at'],
            $row['event_id'],
            $row['severity'],
            $row['module'],
            $row['event_type'],
            $row['ip_address'] ?? '-',
            preg_replace('/[\x00-\x1F\x7F]/u', ' ', (string) $row['message'])
        );
    }

    public static function toJson(array $row): string
    {
        $row['event_data'] = $row['event_data'] !== null ? json_decode((string) $row['event_data'], true) : null;
        return (string) json_encode($row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    }

    private function select(array $filters): Select
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()->from($this->resource->getTableName(self::TABLE), self::COLUMNS);

        if (isset($filters['severities'])) {
            $select->where('severity IN (?)', $filters['severities']);
        }
        if (isset($filters['type'])) {
            str_ends_with($filters['type'], '*')
                ? $select->where('event_type LIKE ?', addcslashes(rtrim($filters['type'], '*'), '%_\\') . '%')
                : $select->where('event_type = ?', $filters['type']);
        }
        if (isset($filters['module'])) {
            $select->where('module = ?', $filters['module']);
        }
        if (isset($filters['since'])) {
            $select->where('created_at >= ?', $filters['since']);
        }
        if (isset($filters['through_id'])) {
            $select->where('event_id <= ?', $filters['through_id']);
        }
        return $select;
    }
}
