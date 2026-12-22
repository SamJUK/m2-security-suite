<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Test\Unit\Service;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Config as BaseConfig;
use SamJUK\SecurityFraud\Service\Identity;

class IdentityTest extends TestCase
{
    #[DataProvider('emails')]
    public function testEmailsNormalise(mixed $input, string $expected): void
    {
        $this->assertSame($expected, Identity::normaliseEmail($input));
    }

    public static function emails(): array
    {
        return [
            'case and spaces' => ['  Jane.Doe@Example.COM ', 'jane.doe@example.com'],
            'plus tag' => ['jane+shop@example.com', 'jane@example.com'],
            'gmail dots' => ['j.a.n.e@gmail.com', 'jane@gmail.com'],
            'googlemail folds to gmail' => ['J.ane+x@googlemail.com', 'jane@gmail.com'],
            'dots kept elsewhere' => ['j.ane@outlook.com', 'j.ane@outlook.com'],
            'not an email' => ['justaname', 'justaname'],
            'array from a crafted request' => [['x'], ''],
            'null' => [null, ''],
        ];
    }

    public function testHashMatchesTheAccountModuleScheme(): void
    {
        $identity = new Identity($this->baseConfig('secret-1'));

        $this->assertSame(hash_hmac('sha256', 'customer:jane@gmail.com', 'secret-1'), $identity->emailHash('J.ane+promo@googlemail.com'));
        $this->assertNotSame($identity->emailHash('jane@gmail.com'), (new Identity($this->baseConfig('secret-2')))->emailHash('jane@gmail.com'));
    }

    public function testMissingEmailHasNoHash(): void
    {
        $identity = new Identity($this->baseConfig('secret'));

        $this->assertNull($identity->emailHash(null));
        $this->assertNull($identity->emailHash('  '));
    }

    public function testDomainAndPrefix(): void
    {
        $this->assertSame('evil-fraud.test', Identity::emailDomain('X@EVIL-Fraud.test '));
        $this->assertNull(Identity::emailDomain('no-at-sign'));
        $this->assertSame('203.0.113.0/24', Identity::ipPrefix('203.0.113.77'));
        $this->assertSame('2001:db8:1::/48', Identity::ipPrefix('2001:db8:1:2::5'));
    }

    private function baseConfig(string $secret): BaseConfig
    {
        $config = $this->createMock(BaseConfig::class);
        $config->method('getInstallSecret')->willReturn($secret);
        return $config;
    }
}
