<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Service;

class Canonical
{
    private const JSON_FLAGS = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR;

    /**
     * Sorted keys and string scalars, so "1" from MySQL and 1 from a model hash the same.
     */
    public static function normalise(array $data): array
    {
        if (!array_is_list($data)) {
            ksort($data, SORT_STRING);
        }
        foreach ($data as $key => $value) {
            $data[$key] = match (true) {
                is_array($value) => self::normalise($value),
                is_bool($value) => $value ? '1' : '0',
                $value === null => null,
                default => (string) $value,
            };
        }
        return $data;
    }

    public static function encode(array $data): string
    {
        return json_encode(self::normalise($data), self::JSON_FLAGS);
    }

    public static function decode(?string $json): ?array
    {
        if ($json === null || $json === '') {
            return null;
        }
        $data = json_decode($json, true);
        return is_array($data) ? $data : null;
    }

    /**
     * Changed keys only. Scalar lists (ACL resources, user ids) report added/removed members.
     */
    public static function diff(?array $before, ?array $after): array
    {
        $before = self::normalise($before ?? []);
        $after = self::normalise($after ?? []);
        $diff = [];

        foreach (array_unique(array_merge(array_keys($before), array_keys($after))) as $key) {
            $old = $before[$key] ?? null;
            $new = $after[$key] ?? null;
            if ($old === $new) {
                continue;
            }
            if (is_array($old) && is_array($new)) {
                $diff[$key] = self::isScalarList($old) && self::isScalarList($new)
                    ? array_filter([
                        'added' => array_values(array_diff($new, $old)),
                        'removed' => array_values(array_diff($old, $new)),
                    ])
                    : self::diff($old, $new);
                continue;
            }
            $diff[$key] = ['before' => $old, 'after' => $new];
        }

        return $diff;
    }

    private static function isScalarList(array $value): bool
    {
        return array_is_list($value) && !array_filter($value, 'is_array');
    }
}
