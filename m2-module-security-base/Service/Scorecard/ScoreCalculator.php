<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Scorecard;

class ScoreCalculator
{
    public function calculate(array $results): int
    {
        $score = 100;

        foreach ($results as $result) {
            $score -= $this->getDeduction($result['status'] ?? HardeningAuditor::STATUS_PASS, $result['severity'] ?? 'low');
        }

        return max(0, $score);
    }

    private function getDeduction(string $status, string $severity): int
    {
        return match ($status) {
            HardeningAuditor::STATUS_FAIL => match ($severity) {
                'critical' => 20,
                'high' => 10,
                'medium' => 5,
                default => 2,
            },
            HardeningAuditor::STATUS_WARNING => match ($severity) {
                'critical' => 10,
                'high', 'medium' => 5,
                default => 2,
            },
            default => 0,
        };
    }
}
