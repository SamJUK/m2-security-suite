<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service;

use SamJUK\SecurityBase\Model\EventHasher;
use SamJUK\SecurityBase\Model\ResourceModel\SecurityEvent as SecurityEventResource;

/**
 * Walks the event hash chain in id order. The first row checked is trusted as the anchor.
 *
 * A break is a row whose own hash does not recompute (edited), a missing hash, or a link
 * that does not match its direct predecessor. Where ids are missing the link cannot be
 * checked: that is reported as a gap (retention deletes rows by severity, so gaps are normal).
 */
class EventChainVerifier
{
    private const BATCH = 1000;

    public function __construct(
        private readonly SecurityEventResource $resource
    ) {
    }

    /**
     * @return array{checked: int, first_id: ?int, last_id: ?int, gaps: array<int, array{after: int, next: int, linked: bool}>, break: ?array{event_id: int, reason: string}}
     */
    public function verify(?int $fromId = null, ?int $lastRows = null): array
    {
        if ($lastRows !== null) {
            $fromId = max($fromId ?? 0, $this->resource->idOfNthNewest($lastRows));
        }

        $result = ['checked' => 0, 'first_id' => null, 'last_id' => null, 'gaps' => [], 'break' => null];
        $afterId = max(0, ($fromId ?? 1) - 1);
        $previous = null;
        // Read the head before bounding the scan, so a concurrent append cannot look like a deletion.
        $head = $this->resource->getChainHead();
        $throughId = $this->resource->getLatestEventId();

        while ($rows = $this->resource->fetchChainBatch($afterId, self::BATCH)) {
            foreach ($rows as $row) {
                $id = (int) $row['event_id'];
                if ($id > $throughId) {
                    break 2;
                }
                $result['first_id'] ??= $id;
                $result['last_id'] = $id;
                $result['checked']++;

                $reason = $this->check($row, $previous, $result['gaps']);
                if ($reason !== null) {
                    $result['break'] = ['event_id' => $id, 'reason' => $reason];
                    return $result;
                }
                $previous = $row;
            }
            $afterId = (int) end($rows)['event_id'];
        }

        return $this->checkHead($result, $previous, $head);
    }

    /**
     * The head row records the newest chained event. A head ahead of the table means rows were
     * deleted from the end, which the links alone cannot show.
     */
    private function checkHead(array $result, ?array $last, ?array $head): array
    {
        if ($head === null || $head['last_event_id'] === 0 || $last === null) {
            return $result;
        }

        if ($head['last_event_id'] > (int) $last['event_id']) {
            $result['break'] = [
                'event_id' => $head['last_event_id'],
                'reason' => sprintf(
                    'chain head records event %d but the newest row is %d (events deleted from the end)',
                    $head['last_event_id'],
                    $last['event_id']
                ),
            ];
        } elseif ($head['last_event_id'] === (int) $last['event_id'] && $head['last_hash'] !== $last['event_hash']) {
            $result['break'] = ['event_id' => (int) $last['event_id'], 'reason' => 'newest row does not match the chain head hash'];
        }

        return $result;
    }

    private function check(array $row, ?array $previous, array &$gaps): ?string
    {
        if (empty($row['event_hash'])) {
            return 'event_hash is missing';
        }
        if (!hash_equals((string) $row['event_hash'], EventHasher::hash($row['prev_hash'] ?: null, $row))) {
            return 'event_hash does not match the row content (row edited)';
        }
        if ($previous === null) {
            return null;
        }

        $contiguous = (int) $row['event_id'] === (int) $previous['event_id'] + 1;
        $linked = (string) $row['prev_hash'] === (string) $previous['event_hash'];

        if (!$contiguous) {
            $gaps[] = ['after' => (int) $previous['event_id'], 'next' => (int) $row['event_id'], 'linked' => $linked];
            return null;
        }

        return $linked ? null : sprintf('prev_hash does not match event %d (row inserted or re-hashed)', $previous['event_id']);
    }
}
