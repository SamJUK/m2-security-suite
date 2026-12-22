<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

use SamJUK\SecurityBase\Model\Severity;

/**
 * Compares what composer.lock says, what vendor/composer/installed.json says and what is on
 * disk. A package directory neither file knows about, or an autoload file outside every
 * installed package, is the shape of Sansec's fake-package backdoors.
 */
class PackageReconciler
{
    public const KIND_UNKNOWN = 'unknown';
    public const KIND_UNLOCKED = 'unlocked';
    public const KIND_MISSING = 'missing';
    public const KIND_VERSION = 'version';
    public const KIND_AUTOLOAD = 'autoload';
    public const KIND_SUSPICIOUS = 'suspicious';

    public const SEVERITIES = [
        self::KIND_UNKNOWN => Severity::CRITICAL,
        self::KIND_AUTOLOAD => Severity::CRITICAL,
        self::KIND_UNLOCKED => Severity::HIGH,
        self::KIND_MISSING => Severity::HIGH,
        self::KIND_VERSION => Severity::HIGH,
        self::KIND_SUSPICIOUS => Severity::HIGH,
    ];

    /**
     * @param array $lock decoded composer.lock
     * @param array $installed decoded vendor/composer/installed.json (Composer 1 or 2)
     * @param string[] $vendorDirs every vendor/<vendor>/<package> directory on disk
     * @param string[] $presentDirs directories that exist, including install paths outside vendor/<a>/<b>
     * @param array<string, string> $autoloadFiles autoload "files" entries: resolved path => as written
     * @param string[] $rootAutoloadFiles the root composer.json autoload(-dev) files
     * @return array<int, array{kind: string, severity: string, path: string, message: string, detail: array}>
     */
    public static function reconcile(
        array $lock,
        array $installed,
        array $vendorDirs,
        array $presentDirs,
        array $autoloadFiles,
        array $rootAutoloadFiles
    ): array {
        $devInstalled = !array_is_list($installed) ? (bool) ($installed['dev'] ?? true) : true;
        $installedPackages = self::indexInstalled(array_is_list($installed) ? $installed : ($installed['packages'] ?? []));
        $lockPackages = self::index($lock['packages'] ?? []);
        $lockDev = self::index($lock['packages-dev'] ?? []);
        $allLocked = $lockPackages + $lockDev;

        $findings = [];
        $knownDirs = [];
        foreach ($allLocked as $name => $package) {
            $knownDirs['vendor/' . $name] = true;
        }
        foreach ($installedPackages as $name => $package) {
            if ($package['dir'] !== null) {
                $knownDirs[$package['dir']] = true;
            }
        }

        foreach ($vendorDirs as $dir) {
            if (!isset($knownDirs[$dir])) {
                $findings[] = self::finding(self::KIND_UNKNOWN, $dir, 'present on disk but in neither composer.lock nor installed.json');
            }
        }

        $present = array_fill_keys($presentDirs, true);
        foreach (($devInstalled ? $allLocked : $lockPackages) as $name => $package) {
            if ($package['type'] === 'metapackage') {
                continue;
            }
            $dir = $installedPackages[$name]['dir'] ?? 'vendor/' . $name;
            if (!isset($present[$dir])) {
                $findings[] = self::finding(self::KIND_MISSING, $dir, sprintf('%s %s is in composer.lock but not on disk', $name, $package['version']));
            }
        }

        foreach ($installedPackages as $name => $package) {
            $dir = $package['dir'] ?? 'vendor/' . $name;
            if (!isset($allLocked[$name])) {
                $findings[] = self::finding(self::KIND_UNLOCKED, $dir, sprintf('%s %s is in installed.json but not in composer.lock', $name, $package['version']));
            } elseif ($allLocked[$name]['version'] !== $package['version']) {
                $findings[] = self::finding(
                    self::KIND_VERSION,
                    $dir,
                    sprintf('%s is %s in composer.lock but %s in installed.json', $name, $allLocked[$name]['version'], $package['version']),
                    ['locked' => $allLocked[$name]['version'], 'installed' => $package['version']]
                );
            }
        }

        $packageDirs = array_values(array_filter(array_column($installedPackages, 'dir')));
        $rootFiles = array_fill_keys(array_map(fn ($file) => ltrim((string) $file, './'), $rootAutoloadFiles), true);
        foreach ($autoloadFiles as $path => $raw) {
            if (isset($rootFiles[$path]) || ($path !== '' && PathMatcher::isUnder($path, $packageDirs))) {
                continue;
            }
            $findings[] = self::finding(
                self::KIND_AUTOLOAD,
                $path === '' ? 'vendor/composer/autoload_files.php' : $path,
                'autoload file outside every installed package: ' . $raw,
                ['entry' => $raw]
            );
        }

        return $findings;
    }

    /**
     * Resolves "vendor/composer/../foo/bar" to "vendor/foo/bar"; null when it climbs out of
     * the root.
     */
    public static function normalise(string $path): ?string
    {
        $parts = [];
        foreach (explode('/', str_replace('\\', '/', $path)) as $part) {
            if ($part === '' || $part === '.') {
                continue;
            }
            if ($part === '..') {
                if (!$parts) {
                    return null;
                }
                array_pop($parts);
                continue;
            }
            $parts[] = $part;
        }
        return implode('/', $parts);
    }

    /**
     * The "files" entries of vendor/composer/autoload_files.php or autoload_static.php, read
     * as text: including them would run a backdoored file. An entry in any other shape is
     * returned under the empty path so it is reported rather than skipped.
     *
     * @return array<string, string> resolved path relative to the root => entry as written
     */
    public static function parseAutoloadFiles(string $source, bool $static): array
    {
        if ($static) {
            if (!preg_match('/public static \$files = array \((.*?)\n\s*\);/s', $source, $block)) {
                return [];
            }
            $source = $block[1];
        } elseif (preg_match('/return array\((.*)\);/s', $source, $block)) {
            $source = $block[1];
        }

        $entries = [];
        foreach (preg_split('/\R/', $source) ?: [] as $line) {
            $line = trim($line);
            if (!str_contains($line, '=>')) {
                continue;
            }
            $path = null;
            if ($static && preg_match("/=>\s*__DIR__\s*\.\s*'([^']*)'\s*\.\s*'([^']*)',?$/", $line, $match)) {
                $path = self::normalise('vendor/composer/' . $match[1] . $match[2]);
            } elseif (!$static && preg_match("/=>\s*\\$(vendorDir|baseDir)\s*\.\s*'([^']*)',?$/", $line, $match)) {
                $path = self::normalise(($match[1] === 'vendorDir' ? 'vendor' : '') . $match[2]);
            }
            $key = $path ?? '';
            if ($key === '' && isset($entries[''])) {
                $entries[''] .= ' | ' . $line;
                continue;
            }
            $entries[$key] = $line;
        }
        return $entries;
    }

    private static function finding(string $kind, string $path, string $message, array $detail = []): array
    {
        return ['kind' => $kind, 'severity' => self::SEVERITIES[$kind], 'path' => $path, 'message' => $message, 'detail' => $detail];
    }

    /** @return array<string, array{version: string, type: string}> */
    private static function index(array $packages): array
    {
        $index = [];
        foreach ($packages as $package) {
            if (isset($package['name'])) {
                $index[strtolower((string) $package['name'])] = [
                    'version' => (string) ($package['version'] ?? ''),
                    'type' => (string) ($package['type'] ?? 'library'),
                ];
            }
        }
        return $index;
    }

    /** @return array<string, array{version: string, type: string, dir: ?string}> */
    private static function indexInstalled(array $packages): array
    {
        $index = self::index($packages);
        foreach ($packages as $package) {
            if (!isset($package['name'])) {
                continue;
            }
            $name = strtolower((string) $package['name']);
            $installPath = $package['install-path'] ?? null;
            $index[$name]['dir'] = match (true) {
                ($package['type'] ?? null) === 'metapackage' => null,
                is_string($installPath) => self::normalise('vendor/composer/' . $installPath),
                default => 'vendor/' . $name,
            };
        }
        return $index;
    }
}
