<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\EventQuery;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class EventsListCommand extends Command
{
    public function __construct(
        private readonly EventQuery $query,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:events:list')
            ->setDescription('List security events, newest first')
            ->addOption('severity', 's', InputOption::VALUE_REQUIRED, 'Minimum severity: ' . implode(', ', Severity::getAll()))
            ->addOption('type', 't', InputOption::VALUE_REQUIRED, 'Event type; a trailing * matches a prefix (login.*)')
            ->addOption('module', 'm', InputOption::VALUE_REQUIRED, 'Module short name')
            ->addOption('since', null, InputOption::VALUE_REQUIRED, 'Anything strtotime() accepts, e.g. --since="-1 hour" or --since=2026-09-29')
            ->addOption('limit', 'l', InputOption::VALUE_REQUIRED, 'Maximum rows', '50')
            ->addOption('json', null, InputOption::VALUE_NONE, 'One JSON object per line');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            $filters = EventQuery::filtersFromInput(
                $input->getOption('severity'),
                $input->getOption('type'),
                $input->getOption('module'),
                $input->getOption('since')
            );
        } catch (\InvalidArgumentException $e) {
            $output->writeln('<error>' . $e->getMessage() . '</error>');
            return Cli::RETURN_FAILURE;
        }

        $rows = $this->query->fetch($filters, max(1, (int) $input->getOption('limit')));
        foreach ($rows as $row) {
            $output->writeln($input->getOption('json') ? EventQuery::toJson($row) : EventQuery::toLine($row), OutputInterface::OUTPUT_RAW);
        }
        if (!$rows && !$input->getOption('json')) {
            $output->writeln('<comment>No matching events.</comment>');
        }

        return Cli::RETURN_SUCCESS;
    }
}
