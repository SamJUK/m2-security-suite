<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

use Magento\Framework\App\Filesystem\DirectoryList;
use SamJUK\SecurityBase\Model\Severity;

class PackageScan
{
    public const EVENT_UNREADABLE = 'integrity.package.unreadable';
    public const EVENT_SUMMARY = 'integrity.package.summary';

    private const MAX_EVENTS = 25;
    private const LICENSE_READ_BYTES = 1048576;

    public function __construct(
        private readonly DirectoryList $directoryList,
        private readonly FileWalker $walker,
        private readonly FileHasher $hasher,
        private readonly DriftStore $drifts,
        private readonly EventLogger $events
    ) {
    }

    /**
     * @return array{findings: array[], recorded: int, complete: bool}
     */
    public function run(): array
    {
        $root = rtrim($this->directoryList->getRoot(), '/') . '/';
        $lock = $this->readJson($root . 'composer.lock');
        $installed = $this->readJson($root . 'vendor/composer/installed.json');
        if ($lock === null || $installed === null) {
            $this->events->log(
                Severity::HIGH,
                self::EVENT_UNREADABLE,
                'Package reconciliation skipped: composer.lock or vendor/composer/installed.json is missing or not valid JSON'
            );
            return ['findings' => [], 'recorded' => 0, 'complete' => false];
        }

        $this->walker->reset();
        $vendorDirs = $this->vendorDirs($root);
        $presentDirs = $vendorDirs;
        foreach ((array_is_list($installed) ? $installed : ($installed['packages'] ?? [])) as $package) {
            $dir = is_string($package['install-path'] ?? null)
                ? PackageReconciler::normalise('vendor/composer/' . $package['install-path'])
                : null;
            if ($dir !== null && is_dir($root . $dir)) {
                $presentDirs[] = $dir;
            }
        }

        $autoload = [];
        foreach (['autoload_files.php' => false, 'autoload_static.php' => true] as $file => $static) {
            $source = @file_get_contents($root . 'vendor/composer/' . $file);
            if ($source === false) {
                $this->walker->addUnreadable('vendor/composer/' . $file);
                continue;
            }
            $autoload += PackageReconciler::parseAutoloadFiles($source, $static);
        }
        $rootJson = $this->readJson($root . 'composer.json');
        if ($rootJson === null) {
            $this->walker->addUnreadable('composer.json');
        }
        $rootFiles = array_merge($rootJson['autoload']['files'] ?? [], $rootJson['autoload-dev']['files'] ?? []);

        $findings = array_merge(
            PackageReconciler::reconcile($lock, $installed, $vendorDirs, array_unique($presentDirs), $autoload, $rootFiles),
            $this->suspiciousLicenses($root)
        );

        $complete = !$this->walker->getUnreadable();
        if (!$complete) {
            $this->events->log(Severity::HIGH, self::EVENT_UNREADABLE, 'Package scan could not read all files or directories');
        }
        return ['findings' => $findings, 'recorded' => $this->record($findings), 'complete' => $complete];
    }

    /** @return string[] */
    private function vendorDirs(string $root): array
    {
        $dirs = [];
        foreach (@scandir($root . 'vendor') ?: [] as $vendor) {
            if (in_array($vendor, ['.', '..', 'bin', 'composer'], true) || !is_dir($root . 'vendor/' . $vendor)) {
                continue;
            }
            foreach (@scandir($root . 'vendor/' . $vendor) ?: [] as $package) {
                if ($package !== '.' && $package !== '..' && is_dir($root . 'vendor/' . $vendor . '/' . $package)) {
                    $dirs[] = 'vendor/' . $vendor . '/' . $package;
                }
            }
        }
        return $dirs;
    }

    private function suspiciousLicenses(string $root): array
    {
        $findings = [];
        foreach ($this->walker->walk($root, 'vendor') as $path => $entry) {
            if ($entry->isLink() || !LicenseSignatures::isLicenseFile($path)) {
                continue;
            }
            $content = @file_get_contents($entry->getPathname(), false, null, 0, self::LICENSE_READ_BYTES);
            if ($content === false) {
                $this->walker->addUnreadable($path);
                continue;
            }
            $signatures = LicenseSignatures::match($content);
            if ($signatures) {
                $findings[] = [
                    'kind' => PackageReconciler::KIND_SUSPICIOUS,
                    'severity' => PackageReconciler::SEVERITIES[PackageReconciler::KIND_SUSPICIOUS],
                    'path' => (string) $path,
                    'message' => 'licence file contains ' . implode(', ', $signatures),
                    'detail' => ['signatures' => $signatures, 'hash' => $this->hasher->hashFile($entry->getPathname())],
                ];
            }
        }
        return $findings;
    }

    private function record(array $findings): int
    {
        usort($findings, fn (array $a, array $b) => Severity::getWeight($b['severity']) <=> Severity::getWeight($a['severity']));
        $recorded = 0;
        $summarised = [];
        foreach ($findings as $finding) {
            $hash = $this->hasher->hashString(json_encode([$finding['kind'], $finding['path'], $finding['message'], $finding['detail']]));
            if ($this->drifts->exists(DriftStore::SOURCE_PACKAGE, $finding['path'], $finding['kind'], $hash, true)) {
                continue;
            }
            $driftId = $this->drifts->record(
                DriftStore::SOURCE_PACKAGE,
                $finding['path'],
                $finding['kind'],
                $finding['severity'],
                null,
                $hash,
                null,
                null,
                ['message' => $finding['message']] + $finding['detail']
            );
            if (++$recorded > self::MAX_EVENTS) {
                $summarised[] = $finding;
                continue;
            }
            $this->events->log(
                $finding['severity'],
                'integrity.package.' . $finding['kind'],
                sprintf('%s: %s (drift #%d)', $finding['path'], $finding['message'], $driftId),
                'integrity_drift',
                (string) $driftId,
                ['path' => $finding['path'], 'kind' => $finding['kind'], 'message' => $finding['message'], 'drift_id' => $driftId] + $finding['detail']
            );
        }
        if ($summarised) {
            $this->events->log(
                $summarised[0]['severity'],
                self::EVENT_SUMMARY,
                sprintf('%d more package finding(s) recorded as drift without an event each', count($summarised)),
                null,
                null,
                ['count' => count($summarised), 'paths' => array_slice(array_column($summarised, 'path'), 0, 100)]
            );
        }
        return $recorded;
    }

    private function readJson(string $file): ?array
    {
        if (!is_file($file) || !is_readable($file)) {
            return null;
        }
        $data = json_decode((string) file_get_contents($file), true);
        return is_array($data) ? $data : null;
    }
}
