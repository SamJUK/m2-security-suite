<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Test\Unit\Service;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Config as BaseConfig;
use SamJUK\SecurityFraud\Service\Identity;
use SamJUK\SecurityFraud\Service\SignatureValues;

class SignatureValuesTest extends TestCase
{
    private const ADDRESS = [
        'email' => 'Mule+1@Evil-Fraud.test',
        'firstname' => ' Test ',
        'lastname' => 'BUYER',
        'street' => ['666  Evil', 'Road '],
        'postcode' => 'sw1a 1aa',
        'country_id' => 'GB',
        'telephone' => '+44 (0)7700 900123',
    ];

    public function testAddressProducesEveryTypeNormalised(): void
    {
        $this->assertSame([
            SignatureValues::EMAIL_DOMAIN => 'evil-fraud.test',
            SignatureValues::ADDRESS => '666 evil road|sw1a1aa|gb',
            SignatureValues::PHONE => '4407700900123',
            SignatureValues::NAME_ADDRESS => 'test buyer|666 evil road|sw1a1aa|gb',
        ], SignatureValues::fromAddress(self::ADDRESS));
    }

    public function testManualInputMatchesTheCheckoutForm(): void
    {
        $fromCheckout = SignatureValues::fromAddress(self::ADDRESS);

        $this->assertSame($fromCheckout[SignatureValues::EMAIL_DOMAIN], SignatureValues::fromInput(SignatureValues::EMAIL_DOMAIN, '@Evil-Fraud.TEST'));
        $this->assertSame($fromCheckout[SignatureValues::EMAIL_DOMAIN], SignatureValues::fromInput(SignatureValues::EMAIL_DOMAIN, 'evil-fraud.test'));
        $this->assertSame($fromCheckout[SignatureValues::ADDRESS], SignatureValues::fromInput(SignatureValues::ADDRESS, '666 EVIL ROAD | SW1A 1AA | gb'));
        $this->assertSame($fromCheckout[SignatureValues::PHONE], SignatureValues::fromInput(SignatureValues::PHONE, '44 07700-900123'));
        $this->assertSame(
            $fromCheckout[SignatureValues::NAME_ADDRESS],
            SignatureValues::fromInput(SignatureValues::NAME_ADDRESS, 'Test Buyer | 666 evil road | sw1a1aa | GB')
        );
    }

    public function testIncompleteInputIsRejectedNotHashedEmpty(): void
    {
        $this->assertSame('', SignatureValues::fromInput(SignatureValues::ADDRESS, '666 evil road | sw1a1aa'));
        $this->assertSame('', SignatureValues::fromInput(SignatureValues::NAME_ADDRESS, 'Test | | sw1a1aa | gb'));
        $this->assertSame('', SignatureValues::fromInput(SignatureValues::EMAIL_DOMAIN, '@'));
        $this->assertSame('', SignatureValues::fromInput('card_bin', '411111'));
        $this->assertSame([], SignatureValues::fromAddress(['street' => '', 'postcode' => null]));
    }

    public function testHmacIsKeyedAndSeparatesTypes(): void
    {
        $config = $this->createMock(BaseConfig::class);
        $config->method('getInstallSecret')->willReturn('secret');
        $values = new SignatureValues(new Identity($config));

        $this->assertSame(hash_hmac('sha256', 'sig:phone_hash:123', 'secret'), $values->hmac(SignatureValues::PHONE, '123'));
        $this->assertNotSame($values->hmac(SignatureValues::PHONE, '123'), $values->hmac(SignatureValues::EMAIL_DOMAIN, '123'));
    }
}
