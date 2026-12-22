<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model;

/**
 * event_hash = sha256(prev_hash . "|" . canonical JSON of the hashed fields, in this order).
 * Values are hashed exactly as stored: strings or null.
 */
class EventHasher
{
    public const FIELDS = [
        'event_type',
        'severity',
        'module',
        'entity_type',
        'entity_id',
        'ip_address',
        'message',
        'event_data',
        'created_at',
    ];

    /**
     * Column limits, so what is hashed is exactly what MySQL stores (SQL_MODE='' truncates silently).
     */
    public const LIMITS = [
        'event_type' => 100,
        'severity' => 20,
        'module' => 100,
        'entity_type' => 100,
        'entity_id' => 100,
        'ip_address' => 45,
        'user_agent' => 500,
        'message' => 500,
    ];

    public const MAX_EVENT_DATA_BYTES = 60000;

    public static function canonical(array $row): string
    {
        $values = [];
        foreach (self::FIELDS as $field) {
            $value = $row[$field] ?? null;
            $values[$field] = $value === null ? null : (string) $value;
        }

        return (string) json_encode($values, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    public static function hash(?string $prevHash, array $row): string
    {
        return hash('sha256', ($prevHash ?? '') . '|' . self::canonical($row));
    }

    /**
     * Scrub invalid UTF-8 and apply column limits in place, before hashing and insert.
     */
    public static function normalise(array $row): array
    {
        foreach (self::LIMITS as $field => $limit) {
            if (isset($row[$field]) && is_scalar($row[$field])) {
                $row[$field] = mb_substr(mb_scrub((string) $row[$field], 'UTF-8'), 0, $limit, 'UTF-8');
            }
        }

        if (isset($row['event_data']) && is_string($row['event_data'])) {
            $data = mb_scrub($row['event_data'], 'UTF-8');
            if (strlen($data) > self::MAX_EVENT_DATA_BYTES) {
                $data = (string) json_encode(['truncated' => true, 'bytes' => strlen($data)]);
            }
            $row['event_data'] = $data;
        }

        return $row;
    }
}
