<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Service;

use Magento\Framework\Exception\LocalizedException;
use SamJUK\SecurityAudit\Api\SnapshotProviderInterface;
use SamJUK\SecurityAudit\Model\Config;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\SecurityEventService;

/**
 * Snapshot is the accepted state. Only three things move it: the baseline, a save made through
 * Magento (when auto-accept is on) and an audited acknowledge. A scan never does.
 */
class Auditor
{
    public const MODULE = 'audit';
    public const EVENT_DRIFT = 'audit.drift.detected';
    public const EVENT_ACKNOWLEDGED = 'audit.drift.acknowledged';
    public const EVENT_CONTENT_FLAGGED = 'audit.content.flagged';
    private const MAX_EVENT_DIFF_BYTES = 20000;

    public function __construct(
        private readonly Registry $registry,
        private readonly SnapshotStore $snapshots,
        private readonly DriftStore $drifts,
        private readonly Config $config,
        private readonly SecurityEventService $events,
        private readonly ActorResolver $actorResolver,
        private readonly StateHasher $hasher,
        private readonly ContentScanner $contentScanner
    ) {
    }

    /**
     * @return array<string, int> entities per type
     */
    public function baseline(?string $type = null): array
    {
        $counts = [];
        foreach ($this->registry->all($type) as $name => $provider) {
            $counts[$name] = $this->snapshots->replaceType($name, $provider->snapshot());
        }
        return $counts;
    }

    /**
     * Compare the database with the accepted snapshot and open a drift for every difference not
     * already described by an open drift. An entity that moves on from its open drift (reverted,
     * deleted again, changed twice) gets a new drift relative to the last reported state, so the
     * newest drift can always be acknowledged. Added or changed content that matches a skimmer
     * signature is CRITICAL whatever the type's severity.
     *
     * @return array<int, array{drift_id: int, type: string, entity_id: string, kind: string, severity: string, message: string, signatures: array<string, string>}>
     */
    public function scan(?string $type = null, array $entityIds = []): array
    {
        $found = [];
        foreach ($this->registry->all($type) as $name => $provider) {
            $stored = $this->snapshots->load($name, $entityIds);
            $current = $this->collect($provider, $entityIds);
            foreach ($this->changes($name, $current, $stored, $entityIds) as $id => $change) {
                [$kind, $before, $after] = $change;
                $since = $change[3] ?? null;
                $id = (string) $id;
                $afterHash = $this->hasher->hash($after);

                $expected = $since === null && $afterHash !== null && ($stored[$id]['expected_hash'] ?? null) === $afterHash;
                $actor = $expected ? $stored[$id]['actor'] : null;
                $diff = Canonical::diff($before, $after);
                $driftId = $this->drifts->record($name, $id, $kind, $before, $after, $diff, DriftStore::STATUS_OPEN, $actor);
                $severity = $expected ? Severity::LOW : $this->severity($name);
                $message = sprintf(
                    '%s %s %s%s: %s',
                    $provider->describe($after ?? $before),
                    $kind,
                    $expected ? 'via Magento by ' . self::actorLabel($actor) . ', awaiting acknowledge' : 'outside Magento',
                    $since ? sprintf(' since drift #%d', $since) : '',
                    $diff ? self::summarise($diff) : 'the stored snapshot no longer matches its keyed hash, so the snapshot table itself was edited'
                );
                $signatures = $after !== null ? $this->contentScanner->scan($provider, $id) : [];
                if ($signatures) {
                    $severity = Severity::CRITICAL;
                    $message .= '. Content signatures: ' . self::formatSignatures($signatures);
                }

                $this->events->createEvent(self::EVENT_DRIFT, $severity, self::MODULE, $message, $name, $id, [
                    'drift_id' => $driftId,
                    'kind' => $kind,
                    'since_drift_id' => $since,
                    'diff' => self::capDiff($diff),
                    'actor' => $actor,
                    'signatures' => $signatures,
                ]);
                $found[] = [
                    'drift_id' => $driftId,
                    'type' => $name,
                    'entity_id' => $id,
                    'kind' => $kind,
                    'severity' => $severity,
                    'message' => $message,
                    'signatures' => $signatures,
                ];
            }
        }
        return $found;
    }

    /**
     * Magento itself wrote these entities. Records the new state as expected, with the actor.
     *
     * @return array<string, array> current state of each entity that still exists
     */
    public function capture(string $type, array $entityIds, ?array $actor = null, bool $emit = true): array
    {
        $entityIds = array_values(array_unique(array_filter(array_map('strval', $entityIds), 'strlen')));
        if (!$entityIds) {
            return [];
        }

        $provider = $this->registry->get($type);
        $current = $this->collect($provider, $entityIds);
        $stored = $this->snapshots->load($type, $entityIds);
        $autoAccept = $this->config->isAutoAcceptViaMagento();
        $open = $this->drifts->latestOpen($type, $entityIds);

        foreach ($this->changes($type, $current, $stored, $entityIds, $open) as $id => $change) {
            [$kind, $before, $after] = $change;
            $since = $change[3] ?? null;
            $id = (string) $id;
            $actor ??= $this->actorResolver->resolve();
            $afterHash = $this->hasher->hash($after);
            $diff = Canonical::diff($before, $after);
            // An entity with unreviewed drift keeps its snapshot even when Magento saves it,
            // or a later ordinary save would fold the outside change into the accepted state.
            $accept = $autoAccept && !isset($open[$id]);

            if ($accept) {
                $after !== null
                    ? $this->snapshots->save($type, $id, $after, $afterHash, $actor)
                    : $this->snapshots->delete($type, $id);
                $this->drifts->record($type, $id, $kind, $before, $after, $diff, DriftStore::STATUS_EXPECTED, $actor);
            } else {
                if ($after !== null && isset($stored[$id])) {
                    $this->snapshots->setExpected($type, $id, $afterHash, $actor);
                }
                $this->drifts->record($type, $id, $kind, $before, $after, $diff, DriftStore::STATUS_OPEN, $actor);
            }

            if ($emit) {
                $this->events->createEvent(
                    'audit.' . $type . '.changed',
                    $accept ? Severity::INFO : Severity::LOW,
                    self::MODULE,
                    sprintf(
                        '%s %s via %s by %s%s%s: %s',
                        $provider->describe($after ?? $before),
                        $kind,
                        $actor['via'] ?? ActorResolver::VIA_UNKNOWN,
                        self::actorLabel($actor),
                        $since ? sprintf(' since open drift #%d', $since) : '',
                        $accept ? '' : ', awaiting acknowledge',
                        self::summarise($diff)
                    ),
                    $type,
                    $id,
                    ['kind' => $kind, 'since_drift_id' => $since, 'diff' => self::capDiff($diff), 'actor' => $actor]
                );
            }

            // Saved through Magento is no excuse: an admin session is enough to plant a skimmer.
            $signatures = $after !== null ? $this->contentScanner->scan($provider, $id) : [];
            if ($signatures) {
                $this->events->createEvent(
                    self::EVENT_CONTENT_FLAGGED,
                    Severity::CRITICAL,
                    self::MODULE,
                    sprintf(
                        '%s %s via %s by %s contains content signatures: %s',
                        $provider->describe($after),
                        $kind,
                        $actor['via'] ?? ActorResolver::VIA_UNKNOWN,
                        self::actorLabel($actor),
                        self::formatSignatures($signatures)
                    ),
                    $type,
                    $id,
                    ['kind' => $kind, 'signatures' => $signatures, 'actor' => $actor]
                );
            }
        }

        return $current;
    }

    /**
     * Bulk deletes in core (expired token purge, consumer delete cascade) carry no ids.
     * Removals are accepted; additions and changes are left for the scan.
     */
    public function acceptRemovals(string $type, ?array $actor = null): void
    {
        $stored = $this->snapshots->load($type);
        if (!$stored) {
            return;
        }
        $current = $this->collect($this->registry->get($type), array_keys($stored));
        $removed = array_keys(array_diff_key($stored, $current));
        if ($removed) {
            $this->capture($type, $removed, $actor);
        }
    }

    /**
     * Accept the current database state for the drifted entity. Refused when the entity has
     * changed again since the drift was detected, so nobody accepts a state they have not seen.
     */
    public function acknowledge(int $driftId, string $note, array $actor): int
    {
        $note = trim($note);
        if ($note === '') {
            throw new LocalizedException(__('A note is required to acknowledge drift.'));
        }
        $drift = $this->drifts->get($driftId);
        if (!$drift) {
            throw new LocalizedException(__('Drift #%1 does not exist.', $driftId));
        }
        if ($drift['status'] !== DriftStore::STATUS_OPEN) {
            throw new LocalizedException(__('Drift #%1 is %2, not open.', $driftId, $drift['status']));
        }

        $type = (string) $drift['entity_type'];
        $id = (string) $drift['entity_id'];
        $provider = $this->registry->get($type);
        $current = $this->collect($provider, [$id])[$id] ?? null;
        $currentHash = $this->hasher->hash($current);
        if ($currentHash !== $drift['after_hash']) {
            throw new LocalizedException(__(
                '%1 has changed again since drift #%2 was detected. Run a scan and acknowledge the newest drift.',
                $provider->describe($current ?? $drift['snapshot_before'] ?? []),
                $driftId
            ));
        }

        $current !== null
            ? $this->snapshots->save($type, $id, $current, null, $actor)
            : $this->snapshots->delete($type, $id);
        $closed = $this->drifts->acknowledgeOpen($type, $id, self::actorLabel($actor), $note);

        $this->events->info(
            self::EVENT_ACKNOWLEDGED,
            self::MODULE,
            sprintf(
                'Drift #%d on %s acknowledged by %s%s (%d open drift(s) closed): %s',
                $driftId,
                $provider->describe($current ?? $drift['snapshot_before'] ?? []),
                self::actorLabel($actor),
                !empty($actor['ip']) ? ' from ' . $actor['ip'] : '',
                $closed,
                mb_substr($note, 0, 200)
            ),
            $type,
            $id,
            ['drift_id' => $driftId, 'closed' => $closed, 'note' => $note, 'actor' => $actor, 'diff' => self::capDiff($drift['diff'] ?? [])]
        );

        return $closed;
    }

    public function severity(string $type): string
    {
        return $this->registry->getSeverity($type) ?? $this->config->getDefaultSeverity();
    }

    public static function actorLabel(?array $actor): string
    {
        return (string) (($actor['username'] ?? '') ?: ($actor['via'] ?? ActorResolver::VIA_UNKNOWN));
    }

    /**
     * @param array<string, string> $signatures
     */
    public static function formatSignatures(array $signatures): string
    {
        return implode(', ', array_map(
            fn (string $id, string $match) => sprintf('%s (%s)', $id, $match),
            array_keys($signatures),
            $signatures
        ));
    }

    public static function summarise(array $diff): string
    {
        $keys = array_keys($diff);
        return $keys ? implode(', ', $keys) : 'no field changes';
    }

    /**
     * Differences from the accepted snapshot, plus entities that have moved on from their newest
     * open drift (reverted, deleted again, changed twice), diffed against that drift's state so
     * the newest drift can always be acknowledged. Numeric ids come back as int keys.
     *
     * @return array<int|string, array{0: string, 1: ?array, 2: ?array, 3?: int}> id => [kind, before, after, since drift id]
     */
    private function changes(string $type, array $current, array $stored, array $entityIds, ?array $open = null): array
    {
        $changes = [];
        $open ??= $this->drifts->latestOpen($type, $entityIds);
        foreach (array_keys($stored + $current + $open) as $id) {
            $after = $current[$id] ?? null;
            $drift = $open[$id] ?? null;
            $before = $drift ? $drift['snapshot_after'] : ($stored[$id]['snapshot'] ?? null);
            $previousHash = $drift ? $drift['after_hash'] : ($stored[$id]['snapshot_hash'] ?? null);
            if ($this->hasher->hash($after) === $previousHash) {
                continue;
            }
            $changes[$id] = [self::kind($before, $after), $before, $after];
            if ($drift) {
                $changes[$id][] = (int) $drift['drift_id'];
            }
        }

        return $changes;
    }

    private static function kind(?array $before, ?array $after): string
    {
        return match (true) {
            $before === null => DriftStore::KIND_ADDED,
            $after === null => DriftStore::KIND_REMOVED,
            default => DriftStore::KIND_CHANGED,
        };
    }

    private function collect(SnapshotProviderInterface $provider, array $entityIds): array
    {
        $states = [];
        foreach ($provider->snapshot(array_map('strval', $entityIds)) as $id => $canonical) {
            $states[(string) $id] = $canonical;
        }
        return $states;
    }

    private static function capDiff(array $diff): array
    {
        return strlen(Canonical::encode($diff)) > self::MAX_EVENT_DIFF_BYTES
            ? ['truncated' => true, 'keys' => array_keys($diff)]
            : $diff;
    }
}
