<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityBase\Service\Scorecard\Acknowledgements;
use SamJUK\SecurityBase\Service\Scorecard\HardeningAuditor;
use SamJUK\SecurityBase\Service\Scorecard\ScoreCalculator;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class HardeningAuditCommand extends Command
{
    private const GATING_SEVERITIES = ['critical', 'high'];

    public function __construct(
        private readonly HardeningAuditor $auditor,
        private readonly ScoreCalculator $scoreCalculator,
        private readonly Acknowledgements $acknowledgements,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:hardening:audit')
            ->setDescription(
                'Run the hardening scorecard. Exits non-zero when an unacknowledged critical or high check fails.'
            );
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $results = $this->auditor->runAudit();
        $gatingFailures = 0;

        $table = new Table($output);
        $table->setHeaders(['Status', 'Severity', 'Check', 'Message']);
        foreach ($results as $result) {
            $acknowledged = $result['status'] !== HardeningAuditor::STATUS_PASS
                && $this->acknowledgements->isAcknowledged($result);

            if (!$acknowledged
                && $result['status'] === HardeningAuditor::STATUS_FAIL
                && in_array($result['severity'], self::GATING_SEVERITIES, true)
            ) {
                $gatingFailures++;
            }

            $table->addRow([
                $this->formatStatus($result['status'], $acknowledged),
                strtoupper($result['severity']),
                $result['check'],
                $result['message'],
            ]);
        }
        $table->render();

        $issues = array_filter($results, fn ($result) => $result['recommendation'] !== '');
        if ($issues) {
            $output->writeln(['', '<comment>Recommendations:</comment>']);
            foreach ($issues as $issue) {
                $output->writeln(sprintf('  - <info>[%s]</info> %s', $issue['check'], $issue['recommendation']));
            }
        }

        $counts = array_count_values(array_column($results, 'status'));
        $output->writeln([
            '',
            sprintf('Hardening score: %d/100', $this->scoreCalculator->calculate($results)),
            sprintf(
                'Results: %d passed, %d failed, %d warnings, %d skipped',
                $counts[HardeningAuditor::STATUS_PASS] ?? 0,
                $counts[HardeningAuditor::STATUS_FAIL] ?? 0,
                $counts[HardeningAuditor::STATUS_WARNING] ?? 0,
                $counts[HardeningAuditor::STATUS_SKIPPED] ?? 0
            ),
        ]);

        if ($gatingFailures > 0) {
            $output->writeln(sprintf(
                '<error>%d unacknowledged critical/high check(s) failed.</error>',
                $gatingFailures
            ));
            return Cli::RETURN_FAILURE;
        }

        return Cli::RETURN_SUCCESS;
    }

    private function formatStatus(string $status, bool $acknowledged): string
    {
        $label = match ($status) {
            HardeningAuditor::STATUS_PASS => '<fg=green>PASS</>',
            HardeningAuditor::STATUS_FAIL => '<fg=red>FAIL</>',
            HardeningAuditor::STATUS_WARNING => '<fg=yellow>WARN</>',
            default => 'SKIP',
        };

        return $acknowledged ? $label . ' (ack)' : $label;
    }
}
