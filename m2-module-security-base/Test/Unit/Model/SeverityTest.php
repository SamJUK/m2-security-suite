<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Model;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Severity;

class SeverityTest extends TestCase
{
    /**
     * @dataProvider severityLevelsProvider
     */
    public function testGetAllContainsSeverityLevel(string $severity): void
    {
        $this->assertContains($severity, Severity::getAll());
    }

    public static function severityLevelsProvider(): array
    {
        return [
            'critical' => [Severity::CRITICAL],
            'high' => [Severity::HIGH],
            'medium' => [Severity::MEDIUM],
            'low' => [Severity::LOW],
            'info' => [Severity::INFO],
        ];
    }

    public function testGetAllReturnsCorrectOrder(): void
    {
        $expected = [
            Severity::CRITICAL,
            Severity::HIGH,
            Severity::MEDIUM,
            Severity::LOW,
            Severity::INFO,
        ];

        $this->assertEquals($expected, Severity::getAll());
    }

    /**
     * @dataProvider severityWeightProvider
     */
    public function testGetWeightReturnsCorrectValue(string $severity, int $expectedWeight): void
    {
        $this->assertEquals($expectedWeight, Severity::getWeight($severity));
    }

    public static function severityWeightProvider(): array
    {
        return [
            'critical has highest weight' => [Severity::CRITICAL, 5],
            'high' => [Severity::HIGH, 4],
            'medium' => [Severity::MEDIUM, 3],
            'low' => [Severity::LOW, 2],
            'info has lowest weight' => [Severity::INFO, 1],
        ];
    }

    public function testGetWeightReturnsZeroForInvalidSeverity(): void
    {
        $this->assertEquals(0, Severity::getWeight('INVALID'));
    }

    public function testCriticalWeightIsHigherThanHigh(): void
    {
        $this->assertGreaterThan(
            Severity::getWeight(Severity::HIGH),
            Severity::getWeight(Severity::CRITICAL)
        );
    }

    public function testHighWeightIsHigherThanMedium(): void
    {
        $this->assertGreaterThan(
            Severity::getWeight(Severity::MEDIUM),
            Severity::getWeight(Severity::HIGH)
        );
    }

    /**
     * @dataProvider validSeverityProvider
     */
    public function testIsValidReturnsTrueForValidSeverities(string $severity): void
    {
        $this->assertTrue(Severity::isValid($severity));
    }

    public static function validSeverityProvider(): array
    {
        return [
            'critical' => [Severity::CRITICAL],
            'high' => [Severity::HIGH],
            'medium' => [Severity::MEDIUM],
            'low' => [Severity::LOW],
            'info' => [Severity::INFO],
        ];
    }

    /**
     * @dataProvider invalidSeverityProvider
     */
    public function testIsValidReturnsFalseForInvalidSeverities(string $severity): void
    {
        $this->assertFalse(Severity::isValid($severity));
    }

    public static function invalidSeverityProvider(): array
    {
        return [
            'empty string' => [''],
            'lowercase critical' => ['critical'],
            'unknown value' => ['UNKNOWN'],
            'numeric' => ['123'],
        ];
    }
}
