<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Test\Unit\Service;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityAccount\Model\AttemptRecord;
use SamJUK\SecurityAccount\Model\Config;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt;
use SamJUK\SecurityAccount\Service\AlertThrottle;
use SamJUK\SecurityAccount\Service\AttemptRecorder;
use SamJUK\SecurityAccount\Service\CustomerLookup;
use SamJUK\SecurityAccount\Service\EventLogger;
use SamJUK\SecurityAccount\Service\Guard;
use SamJUK\SecurityAccount\Service\VelocityGuard;
use SamJUK\SecurityBase\Test\Unit\Fake\NoJitter;

class VelocityGuardTest extends TestCase
{
    private array $events = [];
    private int $stored = 0;

    public function testLogModeAlertsOnceAndNeverRefuses(): void
    {
        $guard = $this->guard(['password_reset/mode' => 'log']);

        $refused = [];
        foreach (range(1, 7) as $ignored) {
            $refused[] = $guard->assess('reset', 'x' . $this->stored . '@example.test', 'rest');
            $this->stored++;
        }

        $this->assertSame(array_fill(0, 7, false), $refused);
        $this->assertSame(['account.reset.flood'], array_column($this->events, 'type'));
        $this->assertSame('ip', $this->events[0]['data']['by']);
        $this->assertSame(5, $this->events[0]['data']['count']);
    }

    public function testBlockModeAllowsTheThresholdThenRefuses(): void
    {
        $guard = $this->guard(['registration/mode' => 'block', 'registration/ip_threshold' => '3']);

        $refused = [];
        foreach (range(1, 5) as $ignored) {
            $refused[] = $guard->assess('register', 'x' . $this->stored . '@example.test', 'graphql');
            $this->stored++;
        }

        $this->assertSame([false, false, false, true, true], $refused);
    }

    public function testOffModeCountsNothing(): void
    {
        $guard = $this->guard(['password_reset/mode' => 'off']);
        $this->stored = 50;

        $this->assertFalse($guard->assess('reset', 'a@example.test', 'web'));
        $this->assertSame([], $this->events);
    }

    private function guard(array $config): VelocityGuard
    {
        $this->events = [];
        $this->stored = 0;

        $scope = $this->createMock(ScopeConfigInterface::class);
        $scope->method('getValue')->willReturnCallback(
            fn (string $path) => $config[substr($path, strlen('samjuk_security_account/'))] ?? null
        );

        $attempts = $this->createMock(Attempt::class);
        $attempts->method('count')->willReturnCallback(fn (array $filters) => isset($filters['ip']) ? $this->stored : 0);

        $recorder = $this->createMock(AttemptRecorder::class);
        $recorder->method('build')->willReturnCallback(
            fn (string $kind, string $action, string $outcome) => new AttemptRecord(
                $kind, $action, $outcome, 'hash', null, 'example.test', null,
                '198.51.100.9', '198.51.100.0/24', null, 'rest', 1790000000
            )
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
                $this->events[] = ['type' => $type, 'data' => $data];
            }
        );

        return new VelocityGuard(
            new Config($scope, new NoJitter()),
            $attempts,
            $recorder,
            new AlertThrottle($cache),
            $events,
            $this->createMock(CustomerLookup::class),
            new Guard($this->createMock(LoggerInterface::class))
        );
    }
}
