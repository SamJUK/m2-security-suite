<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

use Magento\Framework\App\Filesystem\DirectoryList;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\Alert\DiscordFileChanges;
use SamJUK\SecurityBase\Service\AlertService;
use SamJUK\SecurityIntegrity\Model\Config;

/**
 * Deploy-time manifest of keyed file hashes. The scan never moves the baseline on its own:
 * only `security:integrity:baseline`, an acknowledge, or (opt-in) a detected composer deploy.
 */
class Manifest
{
    public const EVENT_BASELINE = 'integrity.baseline.established';
    public const EVENT_BASELINE_MISSING = 'integrity.baseline.missing';
    public const EVENT_DEPLOY = 'integrity.deploy.detected';
    public const EVENT_SUMMARY = 'integrity.file.drift_summary';
    public const EVENT_UNREADABLE = 'integrity.manifest.unreadable';

    public const MAX_FILE_EVENTS = 25;

    public function __construct(
        private readonly Config $config,
        private readonly DirectoryList $directoryList,
        private readonly ManifestBuilder $builder,
        private readonly ManifestStore $store,
        private readonly DriftStore $drifts,
        private readonly FileHasher $hasher,
        private readonly EventLogger $events,
        private readonly AlertService $alerts
    ) {
    }

    /**
     * @param string[]|null $globs only rebaseline these paths
     * @return array{files: int, vendor: int, open_drift: int}
     */
    public function baseline(?array $globs, string $actor): array
    {
        $current = $this->builder->collect($this->config->getManifestIncludes(), $this->config->getManifestExcludes());
        if ($this->builder->getUnreadable()) {
            throw new \RuntimeException('Cannot update the manifest while monitored paths are unreadable.');
        }
        if ($globs === null) {
            $this->store->replace($current);
            $written = $current;
        } else {
            $inScope = fn (string $path) => PathMatcher::matchesAny($path, $globs);
            $written = array_filter($current, $inScope, ARRAY_FILTER_USE_KEY);
            $previous = array_filter($this->store->all(), $inScope, ARRAY_FILTER_USE_KEY);
            $this->store->replace($written, array_keys($previous));
        }

        $counts = [
            'files' => count($written),
            'vendor' => count(array_filter(array_keys($written), fn ($path) => str_starts_with((string) $path, 'vendor/'))),
            'open_drift' => $this->drifts->countOpen(),
        ];
        $this->events->log(
            Severity::INFO,
            self::EVENT_BASELINE,
            sprintf(
                'Integrity manifest %s by %s: %d files (%d under vendor/)',
                $globs === null ? 'established' : 'updated for ' . implode(', ', $globs),
                $actor,
                $counts['files'],
                $counts['vendor']
            ),
            null,
            null,
            $counts + ['actor' => $actor, 'paths' => $globs]
        );
        return $counts;
    }

    /**
     * @return array{baseline: bool, unreadable: int, changes: array[], recorded: int, deploy: bool, rebaselined: string[]}
     */
    public function scan(): array
    {
        return $this->alerts->groupDiscordFileChanges($this->scanManifest(...));
    }

    private function scanManifest(?DiscordFileChanges $batch = null): array
    {
        $result = ['baseline' => true, 'unreadable' => 0, 'changes' => [], 'recorded' => 0, 'deploy' => false, 'rebaselined' => []];
        $baseline = $this->store->all();
        if (!$baseline) {
            $this->events->log(
                Severity::HIGH,
                self::EVENT_BASELINE_MISSING,
                'No integrity manifest to compare with. Run bin/magento security:integrity:baseline.'
            );
            $result['baseline'] = false;
            return $result;
        }

        $current = $this->builder->collect($this->config->getManifestIncludes(), $this->config->getManifestExcludes());
        $unreadable = $this->builder->getUnreadable();
        $result['unreadable'] = count($unreadable);
        $changes = ManifestDiff::diff($baseline, $current);
        if ($unreadable) {
            $changes = array_filter($changes, static fn ($change) => !PathMatcher::isUnder($change['path'], $unreadable));
        }

        if (ManifestDiff::looksLikeDeploy($changes)) {
            $result['deploy'] = true;
            $auto = !$unreadable && $this->config->isDeployAutoRebaseline();
            if ($auto) {
                $managed = array_filter($changes, fn (array $change) => ManifestDiff::isDeployManaged($change['path']));
                $this->store->replace(array_intersect_key($current, $managed), array_keys($managed));
                $result['rebaselined'] = array_keys($managed);
                $batch?->rebaselined(count($managed));
                $changes = array_diff_key($changes, $managed);
            }
            $this->events->log(
                Severity::HIGH,
                self::EVENT_DEPLOY,
                $auto
                    ? sprintf('composer.lock and installed.json changed together: %d vendor/composer file(s) rebaselined automatically', count($result['rebaselined']))
                    : 'composer.lock and installed.json changed together. If this was a deploy, run bin/magento security:integrity:baseline; the drift stays open until then.',
                null,
                null,
                [
                    'auto_rebaseline' => $auto,
                    'rebaselined' => count($result['rebaselined']),
                    'paths' => array_slice($result['rebaselined'], 0, 50),
                ]
            );
        }

        $result['changes'] = $changes;
        $result['recorded'] = $this->record($changes, $batch);

        if ($unreadable) {
            $this->events->log(
                Severity::LOW,
                self::EVENT_UNREADABLE,
                sprintf('Manifest scan could not read %d file(s)', count($unreadable)),
                null,
                null,
                ['count' => count($unreadable), 'paths' => array_slice($unreadable, 0, 20)]
            );
        }
        return $result;
    }

    /**
     * @return array{hash: string, size: int, mode: string}|null the file as it is now
     */
    public function entryFor(string $path): ?array
    {
        $absolute = rtrim($this->directoryList->getRoot(), '/') . '/' . $path;
        if (!is_file($absolute) && !is_link($absolute)) {
            return null;
        }
        $stat = is_link($absolute) ? @lstat($absolute) : @stat($absolute);
        return [
            'hash' => $this->hasher->hashFile($absolute) ?? 'unreadable',
            'size' => $stat === false ? 0 : (int) $stat['size'],
            'mode' => $stat === false ? '' : substr(sprintf('%o', $stat['mode']), -4),
        ];
    }

    public function baselineEntry(string $path): ?array
    {
        return $this->store->getEntry($path);
    }

    public function rebaselinePath(string $path, ?array $entry): void
    {
        $this->store->replace($entry !== null ? [$path => $entry] : [], [$path]);
    }

    private function record(array $changes, ?DiscordFileChanges $batch): int
    {
        $ranked = [];
        foreach ($changes as $change) {
            $change['severity'] = SeverityPolicy::forFile($change['path'], $change['kind']);
            $ranked[] = $change;
        }
        usort($ranked, fn (array $a, array $b) => Severity::getWeight($b['severity']) <=> Severity::getWeight($a['severity']));

        $recorded = 0;
        $summarised = [];
        foreach ($ranked as $change) {
            $afterHash = $change['after']['hash'] ?? null;
            if ($this->drifts->exists(
                DriftStore::SOURCE_MANIFEST,
                $change['path'],
                $change['kind'],
                $afterHash,
                mode: $change['after']['mode'] ?? null
            )) {
                continue;
            }
            $detail = [
                'before' => $change['before'],
                'after' => $change['after'],
            ];
            $driftId = $this->drifts->record(
                DriftStore::SOURCE_MANIFEST,
                $change['path'],
                $change['kind'],
                $change['severity'],
                $change['before']['hash'] ?? null,
                $afterHash,
                $change['after']['size'] ?? null,
                null,
                $detail
            );
            $recorded++;
            $batch?->recorded($change['path'], $change['kind'], $change['severity'], $driftId);

            if ($recorded > self::MAX_FILE_EVENTS) {
                $summarised[] = $change;
                continue;
            }
            $this->events->log(
                $change['severity'],
                'integrity.file.' . $change['kind'],
                sprintf('%s %s%s (drift #%d)', $change['path'], $change['kind'], $this->describeModeChange($change), $driftId),
                'integrity_drift',
                (string) $driftId,
                ['path' => $change['path'], 'kind' => $change['kind'], 'drift_id' => $driftId] + $detail
            );
        }

        if ($summarised) {
            $this->events->log(
                $summarised[0]['severity'],
                self::EVENT_SUMMARY,
                sprintf('%d more file change(s) recorded as drift without an event each', count($summarised)),
                null,
                null,
                [
                    'count' => count($summarised),
                    'by_kind' => array_count_values(array_column($summarised, 'kind')),
                    'paths' => array_slice(array_column($summarised, 'path'), 0, 100),
                ]
            );
        }
        return $recorded;
    }

    private function describeModeChange(array $change): string
    {
        $before = $change['before']['mode'] ?? null;
        $after = $change['after']['mode'] ?? null;
        return $before !== null && $after !== null && $before !== $after ? sprintf(', mode %s -> %s', $before, $after) : '';
    }
}
