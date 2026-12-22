<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Cron;

use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;
use SamJUK\SecurityBase\Service\Scorecard\Acknowledgements;
use SamJUK\SecurityBase\Service\Scorecard\HardeningAuditor;
use SamJUK\SecurityBase\Service\Scorecard\ScoreCalculator;
use SamJUK\SecurityBase\Service\SecurityEventService;

class ScorecardAudit
{
    public const MODULE = 'base';

    public function __construct(
        private readonly HardeningAuditor $auditor,
        private readonly ScoreCalculator $scoreCalculator,
        private readonly Acknowledgements $acknowledgements,
        private readonly SecurityEventService $eventService,
        private readonly ScanHistory $history
    ) {
    }

    public function execute(): void
    {
        $this->history->run('scorecard', $this->process(...));
    }

    private function process(): void
    {
        $results = $this->auditor->runAudit();
        $score = $this->scoreCalculator->calculate($results);

        $this->eventService->info(
            'scorecard.audit.completed',
            self::MODULE,
            sprintf('Weekly hardening scorecard completed. Score: %d/100', $score),
            'scorecard',
            'weekly',
            ['score' => $score, 'total_checks' => count($results)]
        );

        foreach ($results as $result) {
            $isFinding = in_array(
                $result['status'],
                [HardeningAuditor::STATUS_FAIL, HardeningAuditor::STATUS_WARNING],
                true
            );
            if (!$isFinding || $this->acknowledgements->isAcknowledged($result)) {
                continue;
            }

            $this->eventService->createEvent(
                sprintf(
                    'scorecard.%s.%s',
                    $result['id'],
                    $result['status'] === HardeningAuditor::STATUS_FAIL ? 'failed' : 'warned'
                ),
                strtoupper($result['severity']),
                self::MODULE,
                sprintf('[%s] %s', $result['check'], $result['message']),
                'scorecard_check',
                $result['id'],
                [
                    'status' => $result['status'],
                    'recommendation' => $result['recommendation'],
                    'fingerprint' => $this->acknowledgements->fingerprint($result),
                ]
            );
        }
    }
}
