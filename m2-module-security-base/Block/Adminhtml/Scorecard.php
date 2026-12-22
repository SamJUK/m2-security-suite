<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Block\Adminhtml;

use Magento\Backend\Block\Template;
use Magento\Backend\Block\Template\Context;
use SamJUK\SecurityBase\Service\Scorecard\Acknowledgements;
use SamJUK\SecurityBase\Service\Scorecard\HardeningAuditor;
use SamJUK\SecurityBase\Service\Scorecard\ScoreCalculator;

class Scorecard extends Template
{
    private ?array $results = null;

    public function __construct(
        Context $context,
        private readonly HardeningAuditor $auditor,
        private readonly ScoreCalculator $scoreCalculator,
        private readonly Acknowledgements $acknowledgements,
        array $data = []
    ) {
        parent::__construct($context, $data);
    }

    public function getResults(): array
    {
        return $this->results ??= $this->auditor->runAudit();
    }

    public function getScore(): int
    {
        return $this->scoreCalculator->calculate($this->getResults());
    }

    public function getScoreClass(): string
    {
        $score = $this->getScore();
        return match (true) {
            $score >= 80 => 'score-good',
            $score >= 50 => 'score-warning',
            default => 'score-danger',
        };
    }

    public function countByStatus(string $status): int
    {
        return count(array_filter($this->getResults(), fn ($result) => $result['status'] === $status));
    }

    /**
     * @return array{hash: string, user: string, at: string}|null
     */
    public function getAcknowledgement(array $result): ?array
    {
        return $result['status'] !== HardeningAuditor::STATUS_PASS && $this->acknowledgements->isAcknowledged($result)
            ? $this->acknowledgements->get($result['id'])
            : null;
    }

    public function getAcknowledgeUrl(): string
    {
        return $this->getUrl('samjuk_security/scorecard/acknowledge');
    }
}
