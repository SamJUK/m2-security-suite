<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

use Magento\Framework\Exception\LocalizedException;
use SamJUK\SecurityBase\Model\Severity;

class DriftAcknowledger
{
    public const EVENT_ACKNOWLEDGED = 'integrity.drift.acknowledged';

    public function __construct(
        private readonly DriftStore $drifts,
        private readonly Manifest $manifest,
        private readonly Tripwire $tripwire,
        private readonly EventLogger $events
    ) {
    }

    /**
     * Manifest drift: the file as it is now becomes the baseline, refused if it has changed
     * since the drift was recorded (unless it is back to the baseline). Tripwire drift: the path is marked known. Package drift:
     * this exact finding is not reported again.
     *
     * @return int open drifts closed
     */
    public function acknowledge(int $driftId, string $note, string $by): int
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

        $path = (string) $drift['path'];
        switch ($drift['source']) {
            case DriftStore::SOURCE_MANIFEST:
                $entry = $this->manifest->entryFor($path);
                $matches = static fn (?array $state) => ($entry['hash'] ?? null) === ($state['hash'] ?? null)
                    && ($entry['mode'] ?? null) === ($state['mode'] ?? null);
                if (!$matches($drift['detail']['after'] ?? null) && !$matches($this->manifest->baselineEntry($path))) {
                    throw new LocalizedException(__(
                        '%1 has changed again since drift #%2 was recorded. Run a scan and acknowledge the newest drift.',
                        $path,
                        $driftId
                    ));
                }
                $this->manifest->rebaselinePath($path, $entry);
                $closed = $this->drifts->acknowledgeOpen(DriftStore::SOURCE_MANIFEST, $path, $by, $note);
                break;
            case DriftStore::SOURCE_TRIPWIRE:
                $closed = $this->tripwire->acknowledge($path, $note, $by);
                break;
            default:
                $closed = $this->drifts->acknowledgeOpen((string) $drift['source'], $path, $by, $note, $driftId);
        }

        $this->events->log(
            Severity::INFO,
            self::EVENT_ACKNOWLEDGED,
            sprintf('Drift #%d (%s %s %s) acknowledged by %s: %s', $driftId, $drift['source'], $drift['kind'], $path, $by, $note),
            'integrity_drift',
            (string) $driftId,
            ['drift_id' => $driftId, 'source' => $drift['source'], 'path' => $path, 'closed' => $closed, 'by' => $by, 'note' => $note]
        );
        return $closed;
    }
}
