<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Test\Unit\Service;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Api\Data\BlocklistEntryInterface;
use SamJUK\SecurityBase\Service\BlocklistService;
use SamJUK\SecurityFraud\Model\AttemptRecord;
use SamJUK\SecurityFraud\Model\Config;
use SamJUK\SecurityFraud\Model\ResourceModel\Attempt;
use SamJUK\SecurityFraud\Service\AlertThrottle;
use SamJUK\SecurityFraud\Service\Baseline;
use SamJUK\SecurityFraud\Service\Detector;
use SamJUK\SecurityFraud\Service\EventLogger;
use SamJUK\SecurityFraud\Service\Trips;
use SamJUK\SecurityFraud\Test\Unit\Fake\ArrayConfig;
use SamJUK\SecurityFraud\Test\Unit\Fake\MemoryCache;
use SamJUK\SecurityBase\Test\Unit\Fake\NoJitter;

class DetectorTest extends TestCase
{
    private const NOW = 1790000000;

    private array $events = [];
    private array $countCalls = [];
    private array $blocked = [];
    private Trips $trips;

    public function testFailuresPerIpFireOnceAndStopCountingWhileThrottled(): void
    {
        $detector = $this->detector([], fn (array $f) => isset($f['ip']) ? 5 : 0);

        $detector->onFailure($this->attempt());
        $callsAfterFirst = count($this->countCalls);
        $detector->onFailure($this->attempt());

        $this->assertSame(['fraud.cardtest.ip'], array_column($this->events, 'type'));
        $this->assertSame('HIGH', $this->events[0]['severity']);
        $this->assertSame(5, $this->events[0]['data']['count']);
        $this->assertFalse($this->events[0]['data']['blocklisted']);
        $this->assertNotContains(['outcome' => 'failed', 'ip' => '203.0.113.10'], array_column(array_slice($this->countCalls, $callsAfterFirst), 'filters'));
        $this->assertArrayHasKey('fraud.cardtest.ip', $this->trips->forSubject(Trips::IP, '203.0.113.10'));
    }

    public function testBelowEveryThresholdIsSilent(): void
    {
        $this->detector([], fn (array $f) => isset($f['ip']) ? 4 : 2)->onFailure($this->attempt());

        $this->assertSame([], $this->events);
        $this->assertSame([], $this->trips->forSubject(Trips::IP, '203.0.113.10'));
    }

    public function testEmailAndQuoteRulesUseTheirOwnKeysAndThresholds(): void
    {
        $counts = fn (array $f) => match (true) {
            isset($f['email_hash']) => 5,
            isset($f['quote_id']) => 3,
            default => 0,
        };
        $this->detector([], $counts)->onFailure($this->attempt());

        $this->assertSame(['fraud.cardtest.email', 'fraud.cardtest.quote'], array_column($this->events, 'type'));
        $this->assertSame('email_hash', $this->events[0]['entity_type']);
        $this->assertSame(['fraud.cardtest.quote' => self::NOW], $this->trips->forSubject(Trips::QUOTE, '42'));
    }

    public function testBlockModeListsTheIpInTheBaseBlocklist(): void
    {
        $this->detector(['samjuk_security_fraud/cardtest/ip_mode' => 'block'], fn (array $f) => isset($f['ip']) ? 5 : 0)
            ->onFailure($this->attempt());

        $this->assertSame(['203.0.113.10'], $this->blocked);
        $this->assertTrue($this->events[0]['data']['blocklisted']);
    }

    public function testOffModeSkipsTheQuery(): void
    {
        $this->detector(['samjuk_security_fraud/cardtest/ip_mode' => 'off'], fn () => 99)->onFailure($this->attempt(email: null, quoteId: null));

        $this->assertNotContains('fraud.cardtest.ip', array_column($this->events, 'type'));
        $this->assertNotContains(['outcome' => 'failed', 'ip' => '203.0.113.10'], array_column($this->countCalls, 'filters'));
    }

    public function testUnattributableIpAndAdminOrdersAreNotCountedPerIp(): void
    {
        $detector = $this->detector([], fn () => 99);
        $detector->onFailure($this->attempt(email: null, quoteId: null, attributable: false));
        $detector->onAttempt($this->attempt(attributable: false));
        $detector->onFailure($this->attempt(channel: 'admin'));

        $this->assertNotContains('fraud.cardtest.ip', array_column($this->events, 'type'));
        $this->assertNotContains('fraud.velocity.ip', array_column($this->events, 'type'));
    }

    public function testAttemptVelocityRules(): void
    {
        $this->detector([], fn (array $f, int $s, ?string $d) => $d === 'email_hash' ? 5 : 15)->onAttempt($this->attempt());

        $this->assertSame(['fraud.velocity.ip', 'fraud.velocity.emails'], array_column($this->events, 'type'));
        $this->assertSame(['MEDIUM', 'HIGH'], array_column($this->events, 'severity'));
    }

    public function testGlobalSpikeUsesTheBaselineAboveTheFloor(): void
    {
        $failed = fn (array $f) => $f === ['outcome' => 'failed'] ? 26 : 0;

        $this->detector([], $failed, 6.0)->onFailure($this->attempt(email: null, quoteId: null));
        $this->assertNotContains('fraud.cardtest.global', array_column($this->events, 'type'));

        $this->detector([], $failed, 1.0)->onFailure($this->attempt(email: null, quoteId: null));
        $this->assertContains('fraud.cardtest.global', array_column($this->events, 'type'));
    }

    public function testRatioCollapseIsCritical(): void
    {
        $counts = fn (array $f) => match ($f) {
            [] => 10,
            ['outcome' => 'failed'] => 8,
            default => 0,
        };
        $this->detector([], $counts)->onFailure($this->attempt(email: null, quoteId: null));

        $ratio = array_values(array_filter($this->events, fn ($e) => $e['type'] === 'fraud.cardtest.ratio'));
        $this->assertCount(1, $ratio);
        $this->assertSame('CRITICAL', $ratio[0]['severity']);
        $this->assertSame(8, $ratio[0]['data']['failed']);
    }

    #[DataProvider('ratios')]
    public function testRatioMaths(int $attempts, int $failed, bool $expected): void
    {
        $this->assertSame($expected, Detector::ratioCollapsed($attempts, $failed, 10, 70));
    }

    public static function ratios(): array
    {
        return [
            'too few attempts' => [9, 9, false],
            'exactly 70 percent is not above' => [10, 7, false],
            'above 70 percent' => [10, 8, true],
            'large volume' => [1000, 701, true],
            'healthy store' => [100, 20, false],
        ];
    }

    public function testSpikeThreshold(): void
    {
        $this->assertSame(20, Baseline::spikeThreshold(0.0, 20, 5));
        $this->assertSame(21, Baseline::spikeThreshold(4.1, 20, 5));
    }

    private function detector(array $config, callable $count, float $baseline = 0.0): Detector
    {
        $this->events = [];
        $this->countCalls = [];
        $this->blocked = [];
        $this->trips = new Trips(new MemoryCache());

        $attempts = $this->createMock(Attempt::class);
        $attempts->method('count')->willReturnCallback(function (array $filters, int $since, ?string $distinct = null) use ($count) {
            $this->countCalls[] = ['filters' => $filters, 'since' => $since, 'distinct' => $distinct];
            return $count($filters, $since, $distinct);
        });

        $logger = $this->createMock(EventLogger::class);
        $logger->method('log')->willReturnCallback(function (string $severity, string $type, string $message, ?string $entityType = null, ?string $entityId = null, array $data = []): void {
            $this->events[] = ['severity' => $severity, 'type' => $type, 'message' => $message, 'entity_type' => $entityType, 'data' => $data];
        });

        $baselineService = $this->createMock(Baseline::class);
        $baselineService->method('perFiveMinutes')->willReturn($baseline);

        $blocklist = $this->createMock(BlocklistService::class);
        $blocklist->method('blockIp')->willReturnCallback(function (string $ip) {
            $this->blocked[] = $ip;
            return $this->createMock(BlocklistEntryInterface::class);
        });

        return new Detector(
            new Config(new ArrayConfig($config), new NoJitter()),
            $attempts,
            new AlertThrottle(new MemoryCache()),
            $this->trips,
            $logger,
            $baselineService,
            $blocklist
        );
    }

    private function attempt(
        ?string $email = 'hash-a',
        ?int $quoteId = 42,
        bool $attributable = true,
        string $channel = 'rest'
    ): AttemptRecord {
        return new AttemptRecord(
            quoteId: $quoteId,
            maskedId: null,
            customerId: null,
            emailHash: $email,
            emailDomain: 'example.com',
            ip: '203.0.113.10',
            ipPrefix: '203.0.113.0/24',
            userAgentHash: null,
            paymentMethod: 'phase6_failpay',
            grandTotal: 39.0,
            currency: 'USD',
            channel: $channel,
            createdAt: self::NOW,
            ipAttributable: $attributable
        );
    }
}
