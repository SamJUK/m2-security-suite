<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Test\Unit\Service;

use Magento\Framework\Exception\LocalizedException;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityAudit\Model\Config;
use SamJUK\SecurityAudit\Service\ActorResolver;
use SamJUK\SecurityAudit\Service\Auditor;
use SamJUK\SecurityAudit\Service\ContentScanner;
use SamJUK\SecurityAudit\Service\Registry;
use SamJUK\SecurityAudit\Service\StateHasher;
use SamJUK\SecurityBase\Model\Config as BaseConfig;
use SamJUK\SecurityAudit\Test\Unit\Fake\ArrayProvider;
use SamJUK\SecurityAudit\Test\Unit\Fake\InMemoryDriftStore;
use SamJUK\SecurityAudit\Test\Unit\Fake\InMemorySnapshotStore;
use SamJUK\SecurityBase\Service\SecurityEventService;

class AuditorTest extends TestCase
{
    private const ADMIN = ['admin_id' => 1, 'username' => 'alice', 'ip' => '203.0.113.9', 'via' => 'admin'];

    private ArrayProvider $provider;
    private InMemorySnapshotStore $snapshots;
    private InMemoryDriftStore $drifts;
    private StateHasher $hasher;
    private bool $autoAccept = true;
    /** @var array<string, string> what the content scanner reports for every entity */
    private array $signatures = [];
    /** @var array<int, array{string, string, string}> event type, severity, message */
    private array $events = [];

    protected function setUp(): void
    {
        $this->provider = new ArrayProvider(['1' => ['name' => 'alice', 'email' => 'a@example.com']]);
        $baseConfig = $this->createMock(BaseConfig::class);
        $baseConfig->method('getInstallSecret')->willReturn('install-secret');
        $this->hasher = new StateHasher($baseConfig);
        $this->snapshots = new InMemorySnapshotStore($this->hasher);
        $this->drifts = new InMemoryDriftStore($this->hasher);
        $this->auditor()->baseline();
        $this->events = [];
    }

    public function testScanOpensDriftOnceAndNeverMovesTheSnapshot(): void
    {
        $this->provider->rows['1']['email'] = 'evil@example.com';
        $this->provider->rows['99'] = ['name' => 'backdoor', 'email' => 'x@evil.test'];

        $first = $this->auditor()->scan();
        $second = $this->auditor()->scan();

        $this->assertSame(['changed', 'added'], array_column($first, 'kind'));
        $this->assertSame(['MEDIUM', 'MEDIUM'], array_column($first, 'severity'));
        $this->assertSame([], $second);
        $this->assertSame('a@example.com', $this->snapshots->load('thing', ['1'])['1']['snapshot']['email']);
        $this->assertStringContainsString('changed outside Magento: email', $this->events[0][2]);
    }

    public function testCleanDatabaseScansClean(): void
    {
        $this->assertSame([], $this->auditor()->scan());
        $this->assertSame([], $this->events);
    }

    public function testReturningToEarlierOpenStateCreatesAnAcknowledgeableDrift(): void
    {
        $audit = $this->auditor();
        foreach (['B', 'C', 'B'] as $name) {
            $this->provider->rows['1']['name'] = $name;
            $this->assertCount(1, $audit->scan());
            $this->assertSame([], $audit->scan());
        }
        $this->assertSame('C', $this->drifts->get(3)['snapshot_before']['name']);
        $this->assertSame(3, $audit->acknowledge(3, 'Reviewed return to B', self::ADMIN));
        $this->assertSame([], $audit->scan());
    }

    public function testScanDoesNotAttributeAReturnToAnEarlierMagentoSave(): void
    {
        $this->autoAccept = false;
        $audit = $this->auditor();
        $this->provider->rows['1']['name'] = 'B';
        $audit->capture('thing', ['1'], self::ADMIN);
        $this->assertSame(self::ADMIN, $this->drifts->get(1)['actor']);
        $this->assertSame('LOW', $this->events[0][1]);
        $this->assertSame([], $audit->scan());

        $this->provider->rows['1']['name'] = 'C';
        $this->assertCount(1, $audit->scan());
        $this->provider->rows['1']['name'] = 'B';
        $returned = $audit->scan()[0];
        $this->assertSame('MEDIUM', $returned['severity']);
        $this->assertNull($this->drifts->get($returned['drift_id'])['actor']);
        $this->assertStringContainsString('outside Magento since drift #2', $returned['message']);
        $this->assertSame([], $audit->scan());
    }

    public function testCaptureRecordsReturnToEarlierOpenStateOnce(): void
    {
        $this->autoAccept = false;
        foreach (['B', 'C', 'B', 'B'] as $name) {
            $this->provider->rows['1']['name'] = $name;
            $this->auditor()->capture('thing', ['1'], self::ADMIN);
        }
        $this->assertSame([1 => 'open', 2 => 'open', 3 => 'open'], $this->drifts->statuses());
    }

    public function testEntityThatMovesOnFromOpenDriftGetsANewDrift(): void
    {
        $this->provider->rows['99'] = ['name' => 'backdoor'];
        $this->auditor()->scan();
        unset($this->provider->rows['99']);

        $drifts = $this->auditor()->scan();

        $this->assertCount(1, $drifts);
        $this->assertSame('removed', $drifts[0]['kind']);
        $this->assertStringContainsString('since drift #1', $drifts[0]['message']);
    }

    public function testCaptureAcceptsMagentoSaveAndLogsExpectedChange(): void
    {
        $this->provider->rows['1']['email'] = 'new@example.com';

        $this->auditor()->capture('thing', ['1'], self::ADMIN);

        $stored = $this->snapshots->load('thing', ['1'])['1'];
        $this->assertSame('new@example.com', $stored['snapshot']['email']);
        $this->assertSame($stored['snapshot_hash'], $stored['expected_hash']);
        $this->assertSame([1 => 'expected'], $this->drifts->statuses());
        $this->assertSame(['audit.thing.changed', 'INFO'], array_slice($this->events[0], 0, 2));
        $this->assertSame([], $this->auditor()->scan());
    }

    public function testCaptureLeavesSnapshotAloneWhenAutoAcceptIsOff(): void
    {
        $this->autoAccept = false;
        $this->provider->rows['1']['email'] = 'new@example.com';

        $this->auditor()->capture('thing', ['1'], self::ADMIN);
        $scan = $this->auditor()->scan();

        $this->assertSame('a@example.com', $this->snapshots->load('thing', ['1'])['1']['snapshot']['email']);
        $this->assertSame([1 => 'open'], $this->drifts->statuses());
        $this->assertSame([], $scan, 'the hook already opened the drift');
    }

    public function testMagentoSaveNeverFoldsInAnOutsideChange(): void
    {
        $this->provider->rows['1']['email'] = 'evil@example.com';
        $this->auditor()->scan();
        $this->provider->rows['1']['name'] = 'alice2';

        $this->auditor()->capture('thing', ['1'], self::ADMIN);

        $this->assertSame('a@example.com', $this->snapshots->load('thing', ['1'])['1']['snapshot']['email']);
        $this->assertSame([1 => 'open', 2 => 'open'], $this->drifts->statuses());
    }

    public function testCaptureOfUnchangedEntityRecordsNothing(): void
    {
        $this->auditor()->capture('thing', ['1'], self::ADMIN);

        $this->assertSame([], $this->drifts->rows);
        $this->assertSame([], $this->events);
    }

    public function testAcknowledgeAcceptsCurrentStateAndClosesOpenDrift(): void
    {
        $this->provider->rows['1']['email'] = 'evil@example.com';
        $driftId = $this->auditor()->scan()[0]['drift_id'];

        $closed = $this->auditor()->acknowledge($driftId, 'Changed by support, ticket 42', self::ADMIN);

        $this->assertSame(1, $closed);
        $this->assertSame('acknowledged', $this->drifts->get($driftId)['status']);
        $this->assertSame('alice', $this->drifts->get($driftId)['acknowledged_by']);
        $this->assertSame('evil@example.com', $this->snapshots->load('thing', ['1'])['1']['snapshot']['email']);
        $this->assertSame(['audit.drift.acknowledged', 'INFO'], array_slice(end($this->events), 0, 2));
        $this->assertSame([], $this->auditor()->scan());
    }

    public function testAcknowledgeRequiresANote(): void
    {
        $this->provider->rows['1']['email'] = 'evil@example.com';
        $driftId = $this->auditor()->scan()[0]['drift_id'];

        $this->expectException(LocalizedException::class);
        $this->auditor()->acknowledge($driftId, '  ', self::ADMIN);
    }

    public function testAcknowledgeRefusesAStateNobodyHasSeen(): void
    {
        $this->provider->rows['1']['email'] = 'evil@example.com';
        $driftId = $this->auditor()->scan()[0]['drift_id'];
        $this->provider->rows['1']['email'] = 'worse@example.com';

        try {
            $this->auditor()->acknowledge($driftId, 'looks fine', self::ADMIN);
            $this->fail('Acknowledge accepted a state that changed after the drift was detected');
        } catch (LocalizedException $e) {
            $this->assertStringContainsString('changed again', $e->getMessage());
        }
        $this->assertSame('a@example.com', $this->snapshots->load('thing', ['1'])['1']['snapshot']['email']);
        $this->assertSame('open', $this->drifts->get($driftId)['status']);
    }

    public function testAcceptRemovalsIgnoresAdditions(): void
    {
        $this->provider->rows['2'] = ['name' => 'bob'];
        $this->auditor()->capture('thing', ['2'], self::ADMIN);
        unset($this->provider->rows['2']);
        $this->provider->rows['3'] = ['name' => 'sneaky'];

        $this->auditor()->acceptRemovals('thing', self::ADMIN);

        $this->assertArrayNotHasKey('2', $this->snapshots->load('thing'));
        $this->assertSame(['added'], array_column($this->auditor()->scan(), 'kind'));
    }

    public function testDriftWithContentSignatureIsCritical(): void
    {
        $this->provider->rows['1']['email'] = 'changed@example.com';
        $this->signatures = ['svg_onload' => 'content: <svg onload='];

        $drifts = $this->auditor()->scan();

        $this->assertSame('CRITICAL', $drifts[0]['severity']);
        $this->assertSame(['svg_onload' => 'content: <svg onload='], $drifts[0]['signatures']);
        $this->assertStringContainsString('Content signatures: svg_onload (content: <svg onload=)', $this->events[0][2]);
    }

    public function testRemovedEntityIsNotScannedForSignatures(): void
    {
        unset($this->provider->rows['1']);
        $this->signatures = ['atob' => 'content: atob('];

        $drifts = $this->auditor()->scan();

        $this->assertSame('MEDIUM', $drifts[0]['severity']);
        $this->assertSame([], $drifts[0]['signatures']);
    }

    public function testSaveThroughMagentoWithSignatureIsAcceptedButFlagged(): void
    {
        $this->provider->rows['1']['email'] = 'new@example.com';
        $this->signatures = ['external_script' => 'content: https://evil.test/x.js'];

        $this->auditor()->capture('thing', ['1']);

        $this->assertSame(['audit.thing.changed', 'INFO'], array_slice($this->events[0], 0, 2));
        $this->assertSame(['audit.content.flagged', 'CRITICAL'], array_slice($this->events[1], 0, 2));
        $this->assertStringContainsString('external_script (content: https://evil.test/x.js)', $this->events[1][2]);
        $this->assertSame('new@example.com', $this->snapshots->load('thing', ['1'])['1']['snapshot']['email']);
    }

    private function auditor(): Auditor
    {
        $config = $this->createMock(Config::class);
        $config->method('isAutoAcceptViaMagento')->willReturnCallback(fn () => $this->autoAccept);
        $config->method('getDefaultSeverity')->willReturn('HIGH');

        $events = $this->createMock(SecurityEventService::class);
        $events->method('createEvent')->willReturnCallback(function (string $type, string $severity, string $module, string $message) {
            $this->events[] = [$type, $severity, $message];
            return $this->createMock(\SamJUK\SecurityBase\Api\Data\SecurityEventInterface::class);
        });
        $events->method('info')->willReturnCallback(function (string $type, string $module, string $message) {
            $this->events[] = [$type, 'INFO', $message];
            return $this->createMock(\SamJUK\SecurityBase\Api\Data\SecurityEventInterface::class);
        });

        $actors = $this->createMock(ActorResolver::class);
        $actors->method('resolve')->willReturn(self::ADMIN);

        $contentScanner = $this->createMock(ContentScanner::class);
        $contentScanner->method('scan')->willReturnCallback(fn () => $this->signatures);

        return new Auditor(
            new Registry([$this->provider], ['thing' => 'MEDIUM']),
            $this->snapshots,
            $this->drifts,
            $config,
            $events,
            $actors,
            $this->hasher,
            $contentScanner
        );
    }
}
