<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityAudit\Service\Auditor;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class ScanCommand extends Command
{
    public function __construct(
        private readonly Auditor $auditor,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:audit:scan')
            ->setDescription('Compare the database with the audit snapshot now (what the cron does)')
            ->addOption('type', 't', InputOption::VALUE_REQUIRED, 'Only this entity type');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            $drifts = $this->auditor->scan($input->getOption('type') ?: null);
        } catch (\InvalidArgumentException $e) {
            $output->writeln('<error>' . $e->getMessage() . '</error>');
            return Cli::RETURN_FAILURE;
        }

        foreach ($drifts as $drift) {
            $output->writeln(sprintf('#%d [%s] %s', $drift['drift_id'], $drift['severity'], $drift['message']), OutputInterface::OUTPUT_RAW);
        }
        $output->writeln($drifts ? sprintf('<comment>%d new drift(s).</comment>', count($drifts)) : '<info>No new drift.</info>');

        return Cli::RETURN_SUCCESS;
    }
}
