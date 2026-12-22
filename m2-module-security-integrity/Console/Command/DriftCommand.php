<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Console\Command;

use Magento\Framework\Console\Cli;
use Magento\Framework\Exception\LocalizedException;
use SamJUK\SecurityIntegrity\Service\DriftAcknowledger;
use SamJUK\SecurityIntegrity\Service\DriftStore;
use SamJUK\SecurityIntegrity\Service\EventLogger;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class DriftCommand extends Command
{
    public function __construct(
        private readonly DriftStore $drifts,
        private readonly DriftAcknowledger $acknowledger,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:integrity:drift')
            ->setDescription('List integrity drift, newest first, or acknowledge it')
            ->addOption('open', null, InputOption::VALUE_NONE, 'Only drift that is still open')
            ->addOption('source', 's', InputOption::VALUE_REQUIRED, 'manifest, tripwire or package')
            ->addOption('limit', 'l', InputOption::VALUE_REQUIRED, 'Maximum rows', '50')
            ->addOption('acknowledge', null, InputOption::VALUE_REQUIRED, 'Drift id to acknowledge')
            ->addOption('note', null, InputOption::VALUE_REQUIRED, 'Who made the change and why');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if ($driftId = (int) $input->getOption('acknowledge')) {
            try {
                $closed = $this->acknowledger->acknowledge($driftId, (string) $input->getOption('note'), EventLogger::cliUser());
            } catch (LocalizedException $e) {
                $output->writeln('<error>' . $e->getMessage() . '</error>');
                return Cli::RETURN_FAILURE;
            }
            $output->writeln(sprintf('<info>Drift #%d acknowledged, %d open drift(s) closed.</info>', $driftId, $closed));
            return Cli::RETURN_SUCCESS;
        }

        $rows = $this->drifts->fetch(
            (bool) $input->getOption('open'),
            max(1, (int) $input->getOption('limit')),
            $input->getOption('source') ?: null
        );
        foreach ($rows as $row) {
            $output->writeln(sprintf(
                '#%d %s %-12s %-8s %-8s %-10s %s%s',
                $row['drift_id'],
                $row['detected_at'],
                $row['status'],
                $row['severity'],
                $row['source'],
                $row['kind'],
                $row['path'],
                $row['acknowledged_by'] ? sprintf(' [ack %s: %s]', $row['acknowledged_by'], $row['note']) : ''
            ), OutputInterface::OUTPUT_RAW);
        }
        if (!$rows) {
            $output->writeln('<comment>No drift.</comment>');
        }
        return Cli::RETURN_SUCCESS;
    }
}
