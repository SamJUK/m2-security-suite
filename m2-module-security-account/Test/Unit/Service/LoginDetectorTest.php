<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Test\Unit\Service;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityAccount\Model\AttemptRecord;
use SamJUK\SecurityAccount\Model\Config;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt;
use SamJUK\SecurityAccount\Service\AlertThrottle;
use SamJUK\SecurityAccount\Service\Baseline;
use SamJUK\SecurityAccount\Service\CustomerLookup;
use SamJUK\SecurityAccount\Service\EventLogger;
use SamJUK\SecurityAccount\Service\LoginDetector;
use SamJUK\SecurityAccount\Service\Responder;
use SamJUK\SecurityBase\Test\Unit\Fake\NoJitter;

class LoginDetectorTest extends TestCase
{
    private const NOW = 1790000000;

    private array $events = [];
    private array $countCalls = [];
    private array $blocked = [];

    public function testStuffingFiresOnceAndStopsCountingWhileThrottled(): void
    {
        $detector = $this->detector([], fn (array $f, int $s, ?string $distinct) => $distinct === 'username_hash' ? 10 : 1);

        $detector->inspect($this->attempt('failure'), 'a@x.test');
        $countsAfterFirst = count($this->countCalls);
        $detector->inspect($this->attempt('failure'), 'b@x.test');

        $this->assertSame(['account.stuffing.ip'], array_column($this->events, 'type'));
        $this->assertSame('HIGH', $this->events[0]['severity']);
        $this->assertSame(10, $this->events[0]['data']['count']);
        $this->assertNotContains('username_hash', array_column(array_slice($this->countCalls, $countsAfterFirst), 'distinct'));
    }

    public function testBelowEveryThresholdIsSilent(): void
    {
        $this->detector([], fn () => 9)->inspect($this->attempt('failure'), 'a@x.test');

        $this->assertSame([], $this->events);
    }

    public function testCustomerAndAdminIpThresholdsDiffer(): void
    {
        $tenFromOneIp = fn (array $f, int $s, ?string $d) => $d === null && isset($f['ip']) ? 10 : 0;

        $this->detector([], $tenFromOneIp)->inspect($this->attempt('failure', 'admin'), 'root');
        $this->assertSame(['account.bruteforce.ip'], array_column($this->events, 'type'));
        $this->assertSame('admin', $this->events[0]['data']['kind']);

        $this->detector([], $tenFromOneIp)->inspect($this->attempt('failure'), 'a@x.test');
        $this->assertSame([], $this->events);
    }

    public function testBlockModeListsTheIp(): void
    {
        $this->detector(['stuffing/ip_mode' => 'block'], fn (array $f, int $s, ?string $d) => $d === 'username_hash' ? 12 : 0)
            ->inspect($this->attempt('failure'), 'a@x.test');

        $this->assertSame(['198.51.100.7'], $this->blocked);
        $this->assertTrue($this->events[0]['data']['blocked']);
    }

    public function testLogModeNeverBlocks(): void
    {
        $this->detector([], fn () => 100)->inspect($this->attempt('failure'), 'a@x.test');

        $this->assertSame([], $this->blocked);
        $this->assertContains('account.bruteforce.ip', array_column($this->events, 'type'));
    }

    public function testOffModeNeverCounts(): void
    {
        $this->detector([
            'brute_force/ip_mode' => 'off',
            'brute_force/user_mode' => 'off',
            'brute_force/locked_mode' => 'off',
            'stuffing/ip_mode' => 'off',
            'stuffing/global_mode' => 'off',
        ], fn () => 1000)->inspect($this->attempt('locked'), 'a@x.test');

        $this->assertSame([], $this->countCalls);
        $this->assertSame([], $this->events);
    }

    public function testUnattributableIpSkipsPerIpRules(): void
    {
        $this->detector([], fn () => 1000)->inspect($this->attempt('failure', 'customer', false), 'a@x.test');

        $types = array_column($this->events, 'type');
        $this->assertNotContains('account.bruteforce.ip', $types);
        $this->assertNotContains('account.stuffing.ip', $types);
        $this->assertContains('account.bruteforce.user', $types);
    }

    public function testGlobalSpikeUsesBaselineTimesMultiplier(): void
    {
        $global = fn (int $n) => fn (array $f, int $s, ?string $d) => count($f) === 2 && $d === null ? $n : 0;

        $this->detector([], $global(100), 20.0)->inspect($this->attempt('failure'), 'a@x.test');
        $this->assertSame([], $this->events);

        $this->detector([], $global(101), 20.0)->inspect($this->attempt('failure'), 'a@x.test');
        $this->assertSame(['account.stuffing.global'], array_column($this->events, 'type'));
        $this->assertSame('CRITICAL', $this->events[0]['severity']);
        $this->assertSame(100, $this->events[0]['data']['threshold']);
    }

    public function testGlobalSpikeFloorAppliesWithoutBaseline(): void
    {
        $this->assertSame(50, Baseline::spikeThreshold(0.0, 50, 5));
        $this->assertSame(63, Baseline::spikeThreshold(12.5, 50, 5));
    }

    public function testSuccessAfterFailuresForOtherAccountsIsTakeover(): void
    {
        $detector = $this->detector([], function (array $f, int $s, ?string $d, ?string $exclude) {
            return $exclude === 'hash-a' ? 5 : 0;
        });

        $detector->inspect($this->attempt('success', 'customer', true, 42), 'a@x.test');

        $this->assertSame(['account.takeover.suspect'], array_column($this->events, 'type'));
        $this->assertSame('customer', $this->events[0]['entity_type']);
        $this->assertSame('42', $this->events[0]['entity_id']);
    }

    public function testLockedAttemptIsLowOncePerAccount(): void
    {
        $detector = $this->detector([], fn () => 0);

        $detector->inspect($this->attempt('locked'), 'a@x.test');
        $detector->inspect($this->attempt('locked'), 'a@x.test');

        $this->assertSame(['account.locked.attempt'], array_column($this->events, 'type'));
        $this->assertSame('LOW', $this->events[0]['severity']);
        $this->assertSame('customer', $this->events[0]['entity_type']);
        $this->assertSame('7', $this->events[0]['entity_id']);
    }

    private function attempt(string $outcome, string $kind = 'customer', bool $attributable = true, ?int $userId = null): AttemptRecord
    {
        return new AttemptRecord(
            $kind,
            Attempt::ACTION_LOGIN,
            $outcome,
            'hash-a',
            $kind === 'admin' ? 'root' : null,
            $kind === 'admin' ? null : 'x.test',
            $userId,
            '198.51.100.7',
            '198.51.100.0/24',
            null,
            'web',
            self::NOW,
            $attributable
        );
    }

    private function detector(array $config, callable $count, float $baseline = 0.0): LoginDetector
    {
        $this->events = [];
        $this->countCalls = [];
        $this->blocked = [];

        $scope = $this->createMock(ScopeConfigInterface::class);
        $scope->method('getValue')->willReturnCallback(
            fn (string $path) => $config[substr($path, strlen('samjuk_security_account/'))] ?? null
        );

        $attempts = $this->createMock(Attempt::class);
        $attempts->method('count')->willReturnCallback(
            function (array $filters, int $since, ?string $distinct = null, ?string $exclude = null) use ($count) {
                $this->countCalls[] = ['filters' => $filters, 'distinct' => $distinct];
                return $count($filters, $since, $distinct, $exclude);
            }
        );

        $store = [];
        $cache = $this->createMock(CacheInterface::class);
        $cache->method('load')->willReturnCallback(function (string $key) use (&$store) {
            return $store[$key] ?? false;
        });
        $cache->method('save')->willReturnCallback(function ($value, string $key) use (&$store) {
            $store[$key] = $value;
            return true;
        });

        $events = $this->createMock(EventLogger::class);
        $events->method('log')->willReturnCallback(
            function (string $severity, string $type, string $message, ?string $entityType = null, ?string $entityId = null, array $data = []) {
                $this->events[] = ['severity' => $severity, 'type' => $type, 'entity_type' => $entityType, 'entity_id' => $entityId, 'data' => $data];
            }
        );

        $responder = $this->createMock(Responder::class);
        $responder->method('blockIp')->willReturnCallback(function (string $ip) {
            $this->blocked[] = $ip;
            return true;
        });

        $baselineService = $this->createMock(Baseline::class);
        $baselineService->method('perFiveMinutes')->willReturn($baseline);

        $customers = $this->createMock(CustomerLookup::class);
        $customers->method('idsByEmail')->willReturn([7]);

        return new LoginDetector(
            new Config($scope, new NoJitter()),
            $attempts,
            new AlertThrottle($cache),
            $events,
            $responder,
            $baselineService,
            $customers
        );
    }
}
