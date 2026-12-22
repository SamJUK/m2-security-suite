<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\EventHasher;
use SamJUK\SecurityBase\Model\ResourceModel\SecurityEvent as SecurityEventResource;
use SamJUK\SecurityBase\Service\EventChainVerifier;

class EventChainVerifierTest extends TestCase
{
    private ?array $head = null;

    public function testIntactChain(): void
    {
        $result = $this->verify($this->chain(5));
        $this->assertNull($result['break']);
        $this->assertSame(5, $result['checked']);
        $this->assertSame([], $result['gaps']);
    }

    public function testAppendDuringVerificationDoesNotLookLikeDeletion(): void
    {
        $rows = $this->chain(3);
        $resource = $this->createMock(SecurityEventResource::class);
        $head = 2;
        $resource->method('getLatestEventId')->willReturn(2);
        $resource->method('getChainHead')->willReturnCallback(function () use (&$head, $rows) {
            return ['last_event_id' => $head, 'last_hash' => $rows[$head - 1]['event_hash']];
        });
        $resource->method('fetchChainBatch')->willReturnCallback(function (int $after) use (&$head, $rows) {
            if ($after === 0) {
                return array_slice($rows, 0, 2);
            }
            $head = 3;
            return [];
        });
        $result = (new EventChainVerifier($resource))->verify();
        $this->assertNull($result['break']);
        $this->assertSame(2, $result['checked']);
    }

    public function testEditedRowIsReported(): void
    {
        $rows = $this->chain(5);
        $rows[2]['message'] = 'nothing to see here';

        $this->assertSame(['event_id' => 3, 'reason' => 'event_hash does not match the row content (row edited)'], $this->verify($rows)['break']);
    }

    public function testRowsAlreadyPresentBeyondAStaleHeadAreChecked(): void
    {
        $rows = $this->chain(3);
        $this->head = ['last_event_id' => 2, 'last_hash' => $rows[1]['event_hash']];
        $this->assertSame(3, $this->verify($rows)['checked']);
    }

    public function testRehashedRowBreaksTheNextLink(): void
    {
        $rows = $this->chain(5);
        $rows[2]['message'] = 'edited';
        $rows[2]['event_hash'] = EventHasher::hash($rows[2]['prev_hash'], $rows[2]);

        $this->assertSame(4, $this->verify($rows)['break']['event_id']);
    }

    public function testDeletedRowsAreAGapNotABreak(): void
    {
        $rows = $this->chain(6);
        unset($rows[2], $rows[3]);

        $result = $this->verify(array_values($rows));
        $this->assertNull($result['break']);
        $this->assertSame([['after' => 2, 'next' => 5, 'linked' => false]], $result['gaps']);
    }

    public function testFirstRowIsTheAnchor(): void
    {
        $rows = array_slice($this->chain(5), 2);
        $this->assertNull($this->verify($rows)['break']);
    }

    public function testHashIsStableForNullsAndStrings(): void
    {
        $row = ['event_type' => 'x', 'severity' => 'INFO', 'module' => 'base', 'entity_id' => 5, 'created_at' => '2026-09-29 10:00:00'];
        $this->assertSame(EventHasher::hash('abc', $row), EventHasher::hash('abc', ['entity_id' => '5'] + $row));
        $this->assertNotSame(EventHasher::hash(null, $row), EventHasher::hash('', $row + ['message' => '']));
    }

    public function testNormaliseAppliesColumnLimits(): void
    {
        $row = EventHasher::normalise(['message' => str_repeat('é', 600), 'ip_address' => "1.2.3.4\xff"]);
        $this->assertSame(500, mb_strlen($row['message']));
        $this->assertTrue(mb_check_encoding($row['ip_address'], 'UTF-8'));
    }

    private function chain(int $count): array
    {
        $rows = [];
        $prev = null;
        for ($id = 1; $id <= $count; $id++) {
            $row = [
                'event_id' => (string) $id,
                'event_type' => 'test.event',
                'severity' => 'INFO',
                'module' => 'base',
                'entity_type' => null,
                'entity_id' => null,
                'ip_address' => '203.0.113.' . $id,
                'message' => 'event ' . $id,
                'event_data' => '{"n":' . $id . '}',
                'created_at' => '2026-09-29 10:00:0' . $id,
                'prev_hash' => $prev,
            ];
            $row['event_hash'] = EventHasher::hash($prev, $row);
            $prev = $row['event_hash'];
            $rows[] = $row;
        }
        return $rows;
    }

    private function verify(array $rows): array
    {
        $resource = $this->createMock(SecurityEventResource::class);
        $resource->method('fetchChainBatch')->willReturnCallback(
            fn (int $afterId) => array_values(array_filter($rows, fn ($row) => (int) $row['event_id'] > $afterId))
        );
        $resource->method('getChainHead')->willReturn($this->head);
        $resource->method('getLatestEventId')->willReturn((int) (end($rows)['event_id'] ?? 0));
        return (new EventChainVerifier($resource))->verify();
    }

    public function testChainHeadAheadOfTableMeansTailDeletion(): void
    {
        $rows = $this->chain(5);
        $this->head = ['last_event_id' => 5, 'last_hash' => $rows[4]['event_hash']];
        $this->assertNull($this->verify($rows)['break']);

        array_pop($rows);
        $this->assertSame(5, $this->verify($rows)['break']['event_id']);
    }
}
