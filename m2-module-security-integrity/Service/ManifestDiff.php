<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

class ManifestDiff
{
    /**
     * @param array<string, array{hash: string, size: int, mode: string}> $baseline
     * @param array<string, array{hash: string, size: int, mode: string}> $current
     * @return array<string, array{path: string, kind: string, before: ?array, after: ?array}> sorted by path
     */
    public static function diff(array $baseline, array $current): array
    {
        $changes = [];
        foreach ($current as $path => $after) {
            $before = $baseline[$path] ?? null;
            if ($before === null) {
                $changes[$path] = ['path' => (string) $path, 'kind' => DriftStore::KIND_ADDED, 'before' => null, 'after' => $after];
            } elseif ($before['hash'] !== $after['hash'] || $before['mode'] !== $after['mode']) {
                $changes[$path] = ['path' => (string) $path, 'kind' => DriftStore::KIND_CHANGED, 'before' => $before, 'after' => $after];
            }
        }
        foreach (array_diff_key($baseline, $current) as $path => $before) {
            $changes[$path] = ['path' => (string) $path, 'kind' => DriftStore::KIND_REMOVED, 'before' => $before, 'after' => null];
        }
        ksort($changes, SORT_STRING);
        return $changes;
    }

    /**
     * composer.lock and installed.json moving together is what a composer install looks like.
     */
    public static function looksLikeDeploy(array $changes): bool
    {
        return ($changes['composer.lock']['kind'] ?? null) === DriftStore::KIND_CHANGED
            && ($changes['vendor/composer/installed.json']['kind'] ?? null) === DriftStore::KIND_CHANGED;
    }

    public static function isDeployManaged(string $path): bool
    {
        return str_starts_with($path, 'vendor/') || $path === 'composer.json' || $path === 'composer.lock';
    }
}
