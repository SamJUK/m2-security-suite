<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\Exception\LocalizedException;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityIntegrity\Model\Config;

/**
 * No baseline: an executable file where Magento never writes one is a finding on its own.
 * Each path alerts once, then again every realert_hours until someone acknowledges it; a
 * changed file alerts straight away even after an acknowledge.
 */
class Tripwire
{
    public const EVENT_HIT = 'integrity.tripwire.hit';
    public const EVENT_UNEXPECTED = 'integrity.tripwire.unexpected';
    public const EVENT_TIMEOUT = 'integrity.tripwire.timeout';
    public const EVENT_UNREADABLE = 'integrity.tripwire.unreadable';
    public const EVENT_QUARANTINE_FAILED = 'integrity.tripwire.quarantine_failed';
    public const EVENT_ACKNOWLEDGED = 'integrity.tripwire.acknowledged';

    public const REASON_UNEXPECTED = 'unexpected_file';

    private const EVENT_HEAD_BYTES = 120;

    public function __construct(
        private readonly Config $config,
        private readonly DirectoryList $directoryList,
        private readonly ExecutableDetector $detector,
        private readonly FileWalker $walker,
        private readonly FileHasher $hasher,
        private readonly SeenStore $seen,
        private readonly Quarantine $quarantine,
        private readonly DriftStore $drifts,
        private readonly EventLogger $events
    ) {
    }

    /**
     * @return array{hits: array[], scanned: int, unreadable: string[], timed_out: bool, seconds: float}
     */
    public function run(bool $allowQuarantine = true): array
    {
        $started = microtime(true);
        $result = $this->find($started + $this->config->getMaxSeconds());

        $now = time();
        $seen = $this->seen->all();
        $quarantine = $allowQuarantine && $this->config->getTripwireMode() === Config::MODE_QUARANTINE;
        foreach ($result['hits'] as $index => $hit) {
            $result['hits'][$index] = $this->record($hit, $seen[$hit['path']] ?? null, $now, $quarantine);
        }
        $this->prune($seen);

        if ($result['unreadable']) {
            $this->events->log(
                Severity::LOW,
                self::EVENT_UNREADABLE,
                sprintf('Tripwire skipped %d unreadable entries', count($result['unreadable'])),
                null,
                null,
                ['count' => count($result['unreadable']), 'paths' => array_slice($result['unreadable'], 0, 20)]
            );
        }
        if ($result['timed_out']) {
            $this->events->log(
                Severity::HIGH,
                self::EVENT_TIMEOUT,
                sprintf(
                    'Tripwire stopped after %ds with %d files checked; the rest of the tree was not checked this run',
                    $this->config->getMaxSeconds(),
                    $result['scanned']
                ),
                null,
                null,
                ['max_seconds' => $this->config->getMaxSeconds(), 'scanned' => $result['scanned']]
            );
        }

        $result['seconds'] = round(microtime(true) - $started, 2);
        return $result;
    }

    /**
     * @return array{hits: array[], scanned: int, unreadable: string[], timed_out: bool}
     */
    public function find(?float $deadline = null): array
    {
        $root = $this->root();
        $allowed = $this->config->getAllowed();
        $excluded = $this->config->getExcluded();
        $inspectRoots = array_merge($this->config->getContentRoots(), $this->config->getStrictRoots());

        $this->walker->reset();
        $hits = [];
        $scanned = 0;
        foreach (array_unique($this->config->getTripwireRoots()) as $dir) {
            if (is_link($root . $dir)) {
                $this->walker->addUnreadable($dir);
                continue;
            }
            foreach ($this->walker->walk($root, $dir, $excluded, $deadline) as $path => $entry) {
                $scanned++;
                if (isset($hits[$path]) || PathMatcher::matchesAny($path, $allowed)) {
                    continue;
                }
                $hit = $this->inspect($path, $entry, $inspectRoots);
                if ($hit !== null) {
                    $hits[$path] = $hit;
                }
            }
            if ($this->walker->hasTimedOut()) {
                break;
            }
        }

        return [
            'hits' => array_values($hits),
            'scanned' => $scanned,
            'unreadable' => $this->walker->getUnreadable(),
            'timed_out' => $this->walker->hasTimedOut(),
        ];
    }

    /**
     * @return int open tripwire drifts closed
     */
    public function acknowledge(string $path, string $note, string $by): int
    {
        $note = trim($note);
        if ($note === '') {
            throw new LocalizedException(__('A note is required to acknowledge a tripwire hit.'));
        }
        $known = $this->seen->acknowledge($path, $by, $note) > 0;
        $closed = $this->drifts->acknowledgeOpen(DriftStore::SOURCE_TRIPWIRE, $path, $by, $note);
        if (!$known && !$closed && !$this->seen->get($path)) {
            throw new LocalizedException(__('%1 is not a recorded tripwire hit.', $path));
        }
        $this->events->log(
            Severity::INFO,
            self::EVENT_ACKNOWLEDGED,
            sprintf('Tripwire hit %s acknowledged by %s: %s', $path, $by, $note),
            'file',
            $path,
            ['path' => $path, 'by' => $by, 'note' => $note, 'drift_closed' => $closed]
        );
        return $closed;
    }

    private function inspect(string $path, \SplFileInfo $entry, array $inspectRoots): ?array
    {
        $absolute = $entry->getPathname();
        $isLink = $entry->isLink();
        $readable = !$isLink && $entry->isFile() && $entry->isReadable();
        $stat = $isLink ? @lstat($absolute) : @stat($absolute);
        $size = $stat === false ? null : (int) $stat['size'];

        $reason = $this->detector->byName($path);
        $head = null;
        if ($reason === null && PathMatcher::isUnder($path, $inspectRoots)) {
            if (!$readable && !$isLink) {
                $this->walker->addUnreadable($path);
            } elseif ($readable && $size !== null && $size <= $this->config->getContentMaxBytes()) {
                $head = $this->readHead($absolute, ExecutableDetector::HEAD_BYTES);
                $reason = $head === null ? null : $this->detector->byContent($head);
            }
        }

        $severity = Severity::CRITICAL;
        if ($reason === null && PathMatcher::isUnder($path, $this->config->getStrictRoots())) {
            $reason = self::REASON_UNEXPECTED;
            $severity = Severity::HIGH;
        }
        if ($reason === null) {
            return null;
        }

        if ($head === null && $readable) {
            $head = $this->readHead($absolute, self::EVENT_HEAD_BYTES);
        }

        return [
            'path' => $path,
            'reason' => $reason,
            'severity' => $severity,
            'size' => $size,
            'mtime' => $stat === false ? null : (int) $stat['mtime'],
            'link' => $isLink ? (string) @readlink($absolute) : null,
            'head' => $head === null ? null : substr($head, 0, self::EVENT_HEAD_BYTES),
        ];
    }

    private function record(array $hit, ?array $row, int $now, bool $quarantine): array
    {
        $path = $hit['path'];
        $hash = $this->hasher->hashFile($this->root() . $path)
            ?? $this->hasher->hashString('unreadable:' . $hit['size'] . ':' . $hit['mtime']);

        $changed = $row !== null && ($row['hash'] !== $hash || !empty($row['quarantined_to']));
        $acknowledged = $row !== null && !$changed && (int) $row['acknowledged'] === 1;
        $due = $row !== null && !$acknowledged
            && strtotime((string) $row['last_alerted_at']) <= $now - $this->config->getRealertHours() * 3600;
        $alert = $row === null || $changed || $due;

        $timestamp = date('Y-m-d H:i:s', $now);
        $values = [
            'hash' => $hash,
            'reason' => $hit['reason'],
            'size' => $hit['size'],
            'mtime' => $hit['mtime'],
            'last_seen' => $timestamp,
        ];
        if ($alert) {
            $values['last_alerted_at'] = $timestamp;
        }
        if ($changed) {
            $values += [
                'acknowledged' => 0,
                'acknowledged_by' => null,
                'acknowledged_at' => null,
                'note' => null,
                'quarantined_to' => null,
            ];
        }
        $row === null
            ? $this->seen->insert(['path' => $path, 'first_seen' => $timestamp] + $values)
            : $this->seen->update($path, $values);

        $hit['hash'] = $hash;
        $hit['status'] = match (true) {
            $row === null => 'new',
            $changed => 'changed',
            $acknowledged => 'acknowledged',
            $due => 'repeat',
            default => 'suppressed',
        };
        $hit['alerted'] = $alert;
        $hit['quarantined_to'] = null;

        if ($quarantine && !$acknowledged && $hit['link'] === null) {
            try {
                $hit['quarantined_to'] = $this->quarantine->move($path, [
                    'reason' => $hit['reason'],
                    'size' => $hit['size'],
                    'mtime' => $hit['mtime'],
                ]);
                $this->seen->update($path, ['quarantined_to' => $hit['quarantined_to']]);
            } catch (\Throwable $e) {
                $this->events->log(
                    Severity::CRITICAL,
                    self::EVENT_QUARANTINE_FAILED,
                    sprintf('Could not quarantine %s: %s', $path, $e->getMessage()),
                    'file',
                    $path,
                    ['path' => $path, 'error' => $e->getMessage()]
                );
            }
        }

        if ($hit['status'] === 'new' || $hit['status'] === 'changed') {
            $hit['drift_id'] = $this->drifts->record(
                DriftStore::SOURCE_TRIPWIRE,
                $path,
                $hit['status'] === 'new' ? DriftStore::KIND_ADDED : DriftStore::KIND_CHANGED,
                $hit['severity'],
                $row['hash'] ?? null,
                $hash,
                $hit['size'],
                $hit['mtime'],
                [
                    'reason' => $hit['reason'],
                    'head' => $hit['head'] !== null ? ExecutableDetector::printable($hit['head']) : null,
                    'link' => $hit['link'],
                    'quarantined_to' => $hit['quarantined_to'],
                ]
            );
        }
        if ($alert || $hit['quarantined_to'] !== null) {
            $this->alert($hit);
        }
        return $hit;
    }

    private function alert(array $hit): void
    {
        $unexpected = $hit['reason'] === self::REASON_UNEXPECTED;
        $this->events->log(
            $hit['severity'],
            $unexpected ? self::EVENT_UNEXPECTED : self::EVENT_HIT,
            sprintf(
                '%s %s (%s, %s bytes%s)%s',
                $unexpected ? 'Unexpected file' : 'Executable file',
                $hit['path'],
                $hit['reason'],
                $hit['size'] ?? '?',
                $hit['link'] !== null ? ', symlink to ' . $hit['link'] : '',
                $hit['quarantined_to'] !== null ? ' moved to ' . $hit['quarantined_to'] : ''
            ),
            'file',
            $hit['path'],
            [
                'path' => $hit['path'],
                'reason' => $hit['reason'],
                'size' => $hit['size'],
                'mtime' => $hit['mtime'] !== null ? gmdate('c', $hit['mtime']) : null,
                'link' => $hit['link'],
                'head' => $hit['head'] !== null ? ExecutableDetector::printable($hit['head']) : null,
                'head_hex' => $hit['head'] !== null ? bin2hex($hit['head']) : null,
                'hash' => $hit['hash'],
                'status' => $hit['status'],
                'quarantined_to' => $hit['quarantined_to'],
                'drift_id' => $hit['drift_id'] ?? null,
            ]
        );
    }

    /**
     * Forget paths that are gone, so a file dropped again at the same path alerts at once.
     * Quarantined rows stay as the record of where the file went.
     */
    private function prune(array $seen): void
    {
        $root = $this->root();
        $gone = [];
        foreach ($seen as $path => $row) {
            if (empty($row['quarantined_to']) && !file_exists($root . $path) && !is_link($root . $path)) {
                $gone[] = (string) $path;
            }
        }
        $this->seen->delete($gone);
    }

    private function readHead(string $absolute, int $bytes): ?string
    {
        $handle = @fopen($absolute, 'rb');
        if ($handle === false) {
            return null;
        }
        $data = fread($handle, $bytes);
        fclose($handle);
        return $data === false ? null : $data;
    }

    private function root(): string
    {
        return rtrim($this->directoryList->getRoot(), '/') . '/';
    }
}
