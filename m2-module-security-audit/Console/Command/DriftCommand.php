<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityAudit\Service\Canonical;
use SamJUK\SecurityAudit\Service\DriftStore;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class DriftCommand extends Command
{
    public function __construct(
        private readonly DriftStore $drifts,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:audit:drift')
            ->setDescription('List recorded drift, newest first')
            ->addOption('open', null, InputOption::VALUE_NONE, 'Only drift that is still open')
            ->addOption('type', 't', InputOption::VALUE_REQUIRED, 'Only this entity type')
            ->addOption('limit', 'l', InputOption::VALUE_REQUIRED, 'Maximum rows', '50')
            ->addOption('json', null, InputOption::VALUE_NONE, 'One JSON object per line, with before/after/diff');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $rows = $this->drifts->fetch(
            (bool) $input->getOption('open'),
            max(1, (int) $input->getOption('limit')),
            $input->getOption('type') ?: null
        );

        foreach ($rows as $row) {
            if ($input->getOption('json')) {
                $output->writeln(json_encode($row, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE), OutputInterface::OUTPUT_RAW);
                continue;
            }
            $output->writeln(sprintf(
                '#%d %s %-12s %-15s %-30s %-7s %s%s',
                $row['drift_id'],
                $row['detected_at'],
                $row['status'],
                $row['entity_type'],
                $row['entity_id'],
                $row['kind'],
                mb_substr(Canonical::encode($row['diff'] ?? []), 0, 300),
                $row['acknowledged_by'] ? sprintf(' [ack %s: %s]', $row['acknowledged_by'], $row['note']) : ''
            ), OutputInterface::OUTPUT_RAW);
        }
        if (!$rows && !$input->getOption('json')) {
            $output->writeln('<comment>No drift.</comment>');
        }

        return Cli::RETURN_SUCCESS;
    }
}
