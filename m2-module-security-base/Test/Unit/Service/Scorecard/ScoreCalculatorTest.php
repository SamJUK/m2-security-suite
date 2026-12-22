<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service\Scorecard;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Service\Scorecard\ScoreCalculator;

class ScoreCalculatorTest extends TestCase
{
    private ScoreCalculator $calculator;

    protected function setUp(): void
    {
        $this->calculator = new ScoreCalculator();
    }

    public function testAllPassingReturnsHundred(): void
    {
        $results = [
            ['status' => 'pass', 'severity' => 'critical'],
            ['status' => 'pass', 'severity' => 'high'],
            ['status' => 'pass', 'severity' => 'medium'],
            ['status' => 'pass', 'severity' => 'low'],
        ];

        $this->assertSame(100, $this->calculator->calculate($results));
    }

    public function testEmptyResultsReturnsHundred(): void
    {
        $this->assertSame(100, $this->calculator->calculate([]));
    }

    public function testOneCriticalFailDeductsTwenty(): void
    {
        $results = [
            ['status' => 'fail', 'severity' => 'critical'],
        ];

        $this->assertSame(80, $this->calculator->calculate($results));
    }

    public function testOneHighFailDeductsTen(): void
    {
        $results = [
            ['status' => 'fail', 'severity' => 'high'],
        ];

        $this->assertSame(90, $this->calculator->calculate($results));
    }

    public function testOneMediumFailDeductsFive(): void
    {
        $results = [
            ['status' => 'fail', 'severity' => 'medium'],
        ];

        $this->assertSame(95, $this->calculator->calculate($results));
    }

    public function testOneLowFailDeductsTwo(): void
    {
        $results = [
            ['status' => 'fail', 'severity' => 'low'],
        ];

        $this->assertSame(98, $this->calculator->calculate($results));
    }

    public function testCriticalWarningDeductsTen(): void
    {
        $results = [
            ['status' => 'warning', 'severity' => 'critical'],
        ];

        $this->assertSame(90, $this->calculator->calculate($results));
    }

    public function testHighWarningDeductsFive(): void
    {
        $results = [
            ['status' => 'warning', 'severity' => 'high'],
        ];

        $this->assertSame(95, $this->calculator->calculate($results));
    }

    public function testMediumWarningDeductsFive(): void
    {
        $results = [
            ['status' => 'warning', 'severity' => 'medium'],
        ];

        $this->assertSame(95, $this->calculator->calculate($results));
    }

    public function testLowWarningDeductsTwo(): void
    {
        $results = [
            ['status' => 'warning', 'severity' => 'low'],
        ];

        $this->assertSame(98, $this->calculator->calculate($results));
    }

    public function testMultipleFailuresCumulativeDeduction(): void
    {
        $results = [
            ['status' => 'fail', 'severity' => 'critical'],  // -20
            ['status' => 'fail', 'severity' => 'high'],      // -10
            ['status' => 'fail', 'severity' => 'medium'],    // -5
        ];

        $this->assertSame(65, $this->calculator->calculate($results));
    }

    public function testScoreFloorsAtZero(): void
    {
        $results = [
            ['status' => 'fail', 'severity' => 'critical'],  // -20
            ['status' => 'fail', 'severity' => 'critical'],  // -20
            ['status' => 'fail', 'severity' => 'critical'],  // -20
            ['status' => 'fail', 'severity' => 'critical'],  // -20
            ['status' => 'fail', 'severity' => 'critical'],  // -20
            ['status' => 'fail', 'severity' => 'critical'],  // -20 (total -120)
        ];

        $this->assertSame(0, $this->calculator->calculate($results));
    }

    public function testWarningsDeductLessThanFails(): void
    {
        $failResults = [['status' => 'fail', 'severity' => 'critical']];
        $warnResults = [['status' => 'warning', 'severity' => 'critical']];

        $failScore = $this->calculator->calculate($failResults);
        $warnScore = $this->calculator->calculate($warnResults);

        $this->assertGreaterThan($failScore, $warnScore);
    }

    public function testDefaultSeverityTreatsAsLow(): void
    {
        $results = [
            ['status' => 'fail', 'severity' => 'unknown_severity'],
        ];

        $this->assertSame(98, $this->calculator->calculate($results));
    }

    public function testDefaultStatusTreatsAsPass(): void
    {
        $results = [
            ['severity' => 'critical'],
        ];

        $this->assertSame(100, $this->calculator->calculate($results));
    }

    public function testSkippedChecksDoNotDeduct(): void
    {
        $this->assertSame(100, $this->calculator->calculate([['status' => 'skipped', 'severity' => 'critical']]));
    }

    public function testMissingSeverityDefaultsToLow(): void
    {
        $results = [
            ['status' => 'fail'],
        ];

        $this->assertSame(98, $this->calculator->calculate($results));
    }

    #[DataProvider('scoreCalculationProvider')]
    public function testScoreCalculation(array $results, int $expected): void
    {
        $this->assertSame($expected, $this->calculator->calculate($results));
    }

    public static function scoreCalculationProvider(): array
    {
        return [
            'all pass' => [
                [
                    ['status' => 'pass', 'severity' => 'critical'],
                    ['status' => 'pass', 'severity' => 'high'],
                ],
                100,
            ],
            'single critical fail' => [
                [['status' => 'fail', 'severity' => 'critical']],
                80,
            ],
            'single high fail' => [
                [['status' => 'fail', 'severity' => 'high']],
                90,
            ],
            'single medium fail' => [
                [['status' => 'fail', 'severity' => 'medium']],
                95,
            ],
            'single low fail' => [
                [['status' => 'fail', 'severity' => 'low']],
                98,
            ],
            'critical warning' => [
                [['status' => 'warning', 'severity' => 'critical']],
                90,
            ],
            'high warning' => [
                [['status' => 'warning', 'severity' => 'high']],
                95,
            ],
            'medium warning' => [
                [['status' => 'warning', 'severity' => 'medium']],
                95,
            ],
            'low warning' => [
                [['status' => 'warning', 'severity' => 'low']],
                98,
            ],
            'mixed failures and warnings' => [
                [
                    ['status' => 'fail', 'severity' => 'critical'],   // -20
                    ['status' => 'warning', 'severity' => 'high'],    // -5
                    ['status' => 'fail', 'severity' => 'low'],        // -2
                    ['status' => 'pass', 'severity' => 'critical'],   // 0
                ],
                73,
            ],
            'all severity levels failing' => [
                [
                    ['status' => 'fail', 'severity' => 'critical'],  // -20
                    ['status' => 'fail', 'severity' => 'high'],      // -10
                    ['status' => 'fail', 'severity' => 'medium'],    // -5
                    ['status' => 'fail', 'severity' => 'low'],       // -2
                ],
                63,
            ],
            'clamped to zero' => [
                [
                    ['status' => 'fail', 'severity' => 'critical'],
                    ['status' => 'fail', 'severity' => 'critical'],
                    ['status' => 'fail', 'severity' => 'critical'],
                    ['status' => 'fail', 'severity' => 'critical'],
                    ['status' => 'fail', 'severity' => 'critical'],
                    ['status' => 'fail', 'severity' => 'critical'],
                ],
                0,
            ],
            'warnings only' => [
                [
                    ['status' => 'warning', 'severity' => 'critical'],  // -10
                    ['status' => 'warning', 'severity' => 'high'],      // -5
                    ['status' => 'warning', 'severity' => 'medium'],    // -5
                    ['status' => 'warning', 'severity' => 'low'],       // -2
                ],
                78,
            ],
            'exactly at zero boundary' => [
                [
                    ['status' => 'fail', 'severity' => 'critical'],  // -20
                    ['status' => 'fail', 'severity' => 'critical'],  // -20
                    ['status' => 'fail', 'severity' => 'critical'],  // -20
                    ['status' => 'fail', 'severity' => 'critical'],  // -20
                    ['status' => 'fail', 'severity' => 'critical'],  // -20
                ],
                0,
            ],
        ];
    }
}
