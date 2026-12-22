<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Console\Command;

use Magento\Framework\Console\Cli;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Console\Command\HardeningAuditCommand;
use SamJUK\SecurityBase\Service\Scorecard\Acknowledgements;
use SamJUK\SecurityBase\Service\Scorecard\HardeningAuditor;
use SamJUK\SecurityBase\Service\Scorecard\ScoreCalculator;
use Symfony\Component\Console\Tester\CommandTester;

class HardeningAuditCommandTest extends TestCase
{
    public function testCriticalFailureExitsNonZero(): void
    {
        $this->assertSame(Cli::RETURN_FAILURE, $this->exitCode([$this->finding('fail', 'critical')], false));
    }

    public function testHighFailureExitsNonZero(): void
    {
        $this->assertSame(Cli::RETURN_FAILURE, $this->exitCode([$this->finding('fail', 'high')], false));
    }

    public function testAcknowledgedFailureDoesNotGate(): void
    {
        $this->assertSame(Cli::RETURN_SUCCESS, $this->exitCode([$this->finding('fail', 'critical')], true));
    }

    public function testWarningsAndMediumFailuresDoNotGate(): void
    {
        $results = [$this->finding('warning', 'critical'), $this->finding('fail', 'medium'), $this->finding('pass', 'high')];

        $this->assertSame(Cli::RETURN_SUCCESS, $this->exitCode($results, false));
    }

    private function exitCode(array $results, bool $acknowledged): int
    {
        $auditor = $this->createMock(HardeningAuditor::class);
        $auditor->method('runAudit')->willReturn($results);
        $acknowledgements = $this->createMock(Acknowledgements::class);
        $acknowledgements->method('isAcknowledged')->willReturn($acknowledged);

        $tester = new CommandTester(new HardeningAuditCommand($auditor, new ScoreCalculator(), $acknowledgements));

        return $tester->execute([]);
    }

    private function finding(string $status, string $severity): array
    {
        return [
            'id' => $status . '_' . $severity,
            'check' => 'Check',
            'status' => $status,
            'severity' => $severity,
            'message' => 'Message',
            'recommendation' => $status === 'pass' ? '' : 'Fix it',
        ];
    }
}
