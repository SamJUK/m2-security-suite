<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service;

use Magento\Framework\App\Config\ScopeConfigInterface;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Service\InstallJitter;

class InstallJitterTest extends TestCase
{
    public function testSameSeedAndKeyGiveTheSameValue(): void
    {
        $this->assertSame(
            $this->jitter('0123456789abcdef')->jitter('fraud.cardtest.ip', 900),
            $this->jitter('0123456789abcdef')->jitter('fraud.cardtest.ip', 900)
        );
    }

    public function testSeedsAndKeysSpreadTheValues(): void
    {
        $values = [];
        for ($i = 0; $i < 50; $i++) {
            $values[] = $this->jitter(sprintf('%016x', $i * 7919))->jitter('account.ip_window', 300);
        }
        $this->assertGreaterThan(10, count(array_unique($values)));

        $jitter = $this->jitter('0123456789abcdef');
        $byKey = array_map(fn (int $i) => $jitter->jitter('key' . $i, 1000), range(1, 20));
        $this->assertGreaterThan(10, count(array_unique($byKey)));
    }

    public function testIntegersStayInsideTheSpread(): void
    {
        foreach ([3, 5, 8, 10, 30, 60, 300, 900, 3600] as $default) {
            for ($i = 0; $i < 200; $i++) {
                $value = $this->jitter(sprintf('%016x', $i * 104729))->jitter('k' . $default, $default);
                $this->assertIsInt($value);
                $this->assertGreaterThanOrEqual((int) ceil($default * 0.8), $value);
                $this->assertLessThanOrEqual((int) floor($default * 1.2), $value);
            }
        }
    }

    public function testFloatsStayInsideTheSpreadAndCustomSpreadApplies(): void
    {
        for ($i = 0; $i < 200; $i++) {
            $jitter = $this->jitter(sprintf('%016x', $i * 15485863));
            $float = $jitter->jitter('budget', 60.0);
            $this->assertIsFloat($float);
            $this->assertGreaterThanOrEqual(48.0, $float);
            $this->assertLessThanOrEqual(72.0, $float);

            $narrow = $jitter->jitter('window', 1000, 0.05);
            $this->assertGreaterThanOrEqual(950, $narrow);
            $this->assertLessThanOrEqual(1050, $narrow);
        }
    }

    public function testTooSmallToSpreadKeepsTheDefault(): void
    {
        $this->assertSame(1, $this->jitter('0123456789abcdef')->jitter('k', 1));
        $this->assertSame(3, $this->jitter('0123456789abcdef')->jitter('k', 3));
        $this->assertSame(0, $this->jitter('0123456789abcdef')->jitter('k', 0));
    }

    public function testMissingSeedIsDerivedFromTheInstallSecret(): void
    {
        $jitter = $this->jitter(null, 'install-secret');
        $this->assertSame(InstallJitter::deriveSeed('install-secret'), $jitter->getSeed());
        $this->assertMatchesRegularExpression('/^[0-9a-f]{16}$/', $jitter->getSeed());
        $this->assertSame(InstallJitter::deriveSeed('s'), $this->jitter('not-hex!', 's')->getSeed());
    }

    private function jitter(?string $seed, string $secret = 'secret'): InstallJitter
    {
        $scope = $this->createMock(ScopeConfigInterface::class);
        $scope->method('getValue')->willReturn($seed);
        $config = $this->createMock(Config::class);
        $config->method('getInstallSecret')->willReturn($secret);
        return new InstallJitter($scope, $config);
    }
}
