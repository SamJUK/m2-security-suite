<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Test\Unit\Service;

use Magento\Quote\Api\CartRepositoryInterface;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityFraud\Model\AttemptRecord;
use SamJUK\SecurityFraud\Model\Config;
use SamJUK\SecurityFraud\Service\Gate;
use SamJUK\SecurityFraud\Service\RequestContext;
use SamJUK\SecurityFraud\Service\Trips;
use SamJUK\SecurityFraud\Test\Unit\Fake\ArrayConfig;
use SamJUK\SecurityFraud\Test\Unit\Fake\MemoryCache;
use SamJUK\SecurityBase\Test\Unit\Fake\NoJitter;

class GateTest extends TestCase
{
    private const NOW = 1790000000;

    private Trips $trips;

    protected function setUp(): void
    {
        $this->trips = new Trips(new MemoryCache());
    }

    public function testATripInLogModeDoesNotRefuse(): void
    {
        $this->trips->record(Trips::IP, '203.0.113.10', 'fraud.cardtest.ip', self::NOW - 60, 3600);

        $this->assertNull($this->gate([])->refusal($this->attempt()));
    }

    public function testATripRefusesTheNextAttemptOnceItsRuleBlocks(): void
    {
        $this->trips->record(Trips::IP, '203.0.113.10', 'fraud.cardtest.ip', self::NOW - 60, 3600);

        $this->assertSame('fraud.cardtest.ip', $this->gate(['samjuk_security_fraud/cardtest/ip_mode' => 'block'])->refusal($this->attempt()));
    }

    public function testRefusalEndsAfterTheBlockTime(): void
    {
        $this->trips->record(Trips::QUOTE, '42', 'fraud.cardtest.quote', self::NOW - 3600, 7200);

        $gate = $this->gate(['samjuk_security_fraud/cardtest/quote_mode' => 'block']);
        $this->assertNull($gate->refusal($this->attempt()));
    }

    public function testShorterPaymentWindowPreservesEarlierCartTrip(): void
    {
        $cache = new MemoryCache();
        $this->trips = new Trips($cache);
        $cache->now = self::NOW - 4200;
        $this->trips->record(Trips::QUOTE, '42', 'fraud.cardtest.quote', $cache->now, 7200);
        $cache->now += 30;
        $this->trips->record(Trips::QUOTE, '42', 'fraud.payment_info.velocity', $cache->now, 3600);
        $gate = $this->gate([
            'samjuk_security_fraud/cardtest/quote_mode' => 'block',
            'samjuk_security_fraud/general/block_ttl' => '7200',
        ]);
        $cache->now = self::NOW;
        $this->assertSame('fraud.cardtest.quote', $gate->refusal($this->attempt()));
        $cache->now += 3000;
        $this->assertSame([], $this->trips->forSubject(Trips::QUOTE, '42'));
    }

    public function testEmailTripsFollowTheNormalisedHash(): void
    {
        $this->trips->record(Trips::EMAIL, 'hash-a', 'fraud.cardtest.email', self::NOW - 10, 3600);

        $gate = $this->gate(['samjuk_security_fraud/cardtest/email_mode' => 'block']);
        $this->assertSame('fraud.cardtest.email', $gate->refusal($this->attempt()));
        $this->assertNull($gate->refusal($this->attempt(email: 'hash-b')));
    }

    public function testCouponGuessingNeverRefusesOrders(): void
    {
        $this->trips->record(Trips::IP, '203.0.113.10', 'fraud.coupon.guessing', self::NOW - 10, 3600);

        $this->assertNull($this->gate(['samjuk_security_fraud/coupon/guessing_mode' => 'block'])->refusal($this->attempt()));
    }

    public function testAllowlistedIpIsNeverRefusedByIp(): void
    {
        $this->trips->record(Trips::IP, '203.0.113.10', 'fraud.velocity.ip', self::NOW - 10, 3600);

        $gate = $this->gate(['samjuk_security_fraud/velocity/ip_mode' => 'block'], allowlisted: true);
        $this->assertNull($gate->refusal($this->attempt()));
    }

    private function gate(array $config, bool $allowlisted = false): Gate
    {
        $context = $this->createMock(RequestContext::class);
        $context->method('isAllowlisted')->willReturn($allowlisted);

        return new Gate(
            new Config(new ArrayConfig($config), new NoJitter()),
            $this->trips,
            $context,
            $this->createMock(CartRepositoryInterface::class)
        );
    }

    private function attempt(string $email = 'hash-a'): AttemptRecord
    {
        return new AttemptRecord(42, null, null, $email, 'example.com', '203.0.113.10', '203.0.113.0/24', null, 'checkmo', 10.0, 'USD', 'rest', self::NOW, true);
    }
}
