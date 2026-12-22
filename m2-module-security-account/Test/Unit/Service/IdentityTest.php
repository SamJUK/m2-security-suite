<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Test\Unit\Service;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityAccount\Service\Identity;
use SamJUK\SecurityBase\Model\Config as BaseConfig;

class IdentityTest extends TestCase
{
    #[DataProvider('customerEmails')]
    public function testCustomerEmailsNormalise(mixed $input, string $expected): void
    {
        $this->assertSame($expected, Identity::normalise(Identity::KIND_CUSTOMER, $input));
    }

    public static function customerEmails(): array
    {
        return [
            'case and spaces' => ['  Jane.Doe@Example.COM ', 'jane.doe@example.com'],
            'plus tag' => ['jane+shop@example.com', 'jane@example.com'],
            'gmail dots' => ['j.a.n.e@gmail.com', 'jane@gmail.com'],
            'googlemail folds to gmail' => ['J.ane+x@googlemail.com', 'jane@gmail.com'],
            'dots kept elsewhere' => ['j.ane@outlook.com', 'j.ane@outlook.com'],
            'not an email' => ['justaname', 'justaname'],
            'array from a crafted form' => [['x'], ''],
            'null' => [null, ''],
        ];
    }

    public function testAdminUsernamesOnlyLowercase(): void
    {
        $this->assertSame('ops+a.b@gmail.com', Identity::normalise(Identity::KIND_ADMIN, 'Ops+A.B@Gmail.com'));
        $this->assertSame('admin', Identity::adminUsername(' Admin '));
    }

    public function testHashIsKeyedAndSeparatesKinds(): void
    {
        $identity = $this->identity('secret-one');

        $this->assertSame($identity->hash('customer', 'J.ane@gmail.com'), $identity->hash('customer', 'jane+a@gmail.com'));
        $this->assertNotSame($identity->hash('customer', 'jane'), $identity->hash('admin', 'jane'));
        $this->assertNotSame($identity->hash('customer', 'jane@x.test'), $this->identity('secret-two')->hash('customer', 'jane@x.test'));
        $this->assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $identity->hash('customer', 'jane@x.test'));
    }

    public function testEmailDomain(): void
    {
        $this->assertSame('example.com', Identity::emailDomain('Jane@Example.com'));
        $this->assertNull(Identity::emailDomain('nodomain'));
        $this->assertNull(Identity::emailDomain(['a@b.c']));
    }

    public function testIpPrefix(): void
    {
        $this->assertSame('203.0.113.0/24', Identity::ipPrefix('203.0.113.77'));
        $this->assertSame('2001:db8:1::/48', Identity::ipPrefix('2001:db8:1:2::5'));
    }

    private function identity(string $secret): Identity
    {
        $config = $this->createMock(BaseConfig::class);
        $config->method('getInstallSecret')->willReturn($secret);
        return new Identity($config);
    }
}
