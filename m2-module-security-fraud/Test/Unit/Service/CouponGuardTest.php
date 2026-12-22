<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Test\Unit\Service;

use Magento\Framework\Exception\CouldNotSaveException;
use Magento\Framework\Exception\NoSuchEntityException;
use Magento\Framework\Phrase;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityFraud\Model\Config;
use SamJUK\SecurityFraud\Service\AlertThrottle;
use SamJUK\SecurityFraud\Service\Counter;
use SamJUK\SecurityFraud\Service\CouponGuard;
use SamJUK\SecurityFraud\Service\EventLogger;
use SamJUK\SecurityFraud\Service\Guard;
use SamJUK\SecurityFraud\Service\Identity;
use SamJUK\SecurityFraud\Service\RequestContext;
use SamJUK\SecurityFraud\Service\Trips;
use SamJUK\SecurityFraud\Test\Unit\Fake\ArrayConfig;
use SamJUK\SecurityFraud\Test\Unit\Fake\MemoryCache;
use SamJUK\SecurityBase\Test\Unit\Fake\NoJitter;

class CouponGuardTest extends TestCase
{
    private array $events = [];
    private MemoryCache $cache;

    public function testOnlyCoresInvalidCodeFailureCounts(): void
    {
        $this->assertTrue(CouponGuard::isInvalidCodeFailure(new NoSuchEntityException(new Phrase(CouponGuard::INVALID_MESSAGE))));
        $this->assertFalse(CouponGuard::isInvalidCodeFailure(new NoSuchEntityException(new Phrase('The "%1" Cart doesn\'t contain products.', [5]))));
        $this->assertFalse(CouponGuard::isInvalidCodeFailure(new CouldNotSaveException(new Phrase('The coupon code couldn\'t be applied: limit'))));
    }

    public function testCartPageComparison(): void
    {
        $this->assertTrue(CouponGuard::codeMatches('SAVE10', 'SAVE10'));
        $this->assertFalse(CouponGuard::codeMatches('SAVE10', ''));
        $this->assertFalse(CouponGuard::codeMatches('save10', 'SAVE10'));
        $this->assertFalse(CouponGuard::codeMatches('SAVE10', null));
    }

    public function testDistinctCodesAlertOnceAndRetriesDoNotCount(): void
    {
        $guard = $this->guard([]);
        for ($i = 0; $i < 9; $i++) {
            $guard->recordInvalid('BOGUS' . $i);
            $guard->recordInvalid('bogus' . $i);
        }
        $this->assertSame([], $this->events);

        $guard->recordInvalid('BOGUS9');
        $guard->recordInvalid('BOGUS10');

        $this->assertCount(1, $this->events);
        $this->assertSame(10, $this->events[0]['count']);
        foreach ($this->cache->data as $value) {
            $this->assertStringNotContainsStringIgnoringCase('bogus', (string) $value);
        }
    }

    public function testConfiguredThresholdOverTwoHundred(): void
    {
        $guard = $this->guard(['samjuk_security_fraud/coupon/guessing_threshold' => '201']);
        for ($i = 0; $i < 200; $i++) {
            $guard->recordInvalid('CODE' . $i);
        }
        $this->assertSame([], $this->events);
        $guard->recordInvalid('CODE200');
        $this->assertSame([201], array_column($this->events, 'count'));
    }

    public function testBlockAppliesOnlyAfterATripInBlockMode(): void
    {
        $guard = $this->guard(['samjuk_security_fraud/coupon/guessing_mode' => 'block']);
        $this->assertFalse($guard->isBlocked());

        for ($i = 0; $i < 10; $i++) {
            $guard->recordInvalid('CODE' . $i);
        }
        $this->assertTrue($guard->isBlocked());
        $this->assertFalse($this->guard(['samjuk_security_fraud/coupon/guessing_mode' => 'log'], $this->cache)->isBlocked());
    }

    private function guard(array $config, ?MemoryCache $cache = null): CouponGuard
    {
        $this->events = [];
        $this->cache = $cache ?? new MemoryCache();

        $context = $this->createMock(RequestContext::class);
        $context->method('ip')->willReturn('203.0.113.32');
        $context->method('isAttributable')->willReturn(true);
        $context->method('isAllowlisted')->willReturn(false);
        $context->method('isStorefront')->willReturn(true);
        $context->method('channel')->willReturn('rest');

        $identity = $this->createMock(Identity::class);
        $identity->method('hmac')->willReturnCallback(fn (string $value) => hash_hmac('sha256', $value, 'k'));

        $logger = $this->createMock(EventLogger::class);
        $logger->method('log')->willReturnCallback(function (string $s, string $t, string $m, ?string $et = null, ?string $ei = null, array $data = []): void {
            $this->events[] = $data;
        });

        return new CouponGuard(
            new Config(new ArrayConfig($config), new NoJitter()),
            new Counter($this->cache),
            new AlertThrottle($this->cache),
            new Trips($this->cache),
            $identity,
            $logger,
            $context,
            new Guard($this->createMock(LoggerInterface::class))
        );
    }
}
