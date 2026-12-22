<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityBase\Service\EventQuery;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class EventsTailCommand extends Command
{
    private const POLL_SECONDS = 2;

    public function __construct(
        private readonly EventQuery $query,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:events:tail')
            ->setDescription('Follow new security events (polls every 2 seconds, Ctrl-C to stop)')
            ->addOption('severity', 's', InputOption::VALUE_REQUIRED, 'Minimum severity')
            ->addOption('type', 't', InputOption::VALUE_REQUIRED, 'Event type; a trailing * matches a prefix')
            ->addOption('module', 'm', InputOption::VALUE_REQUIRED, 'Module short name')
            ->addOption('lines', null, InputOption::VALUE_REQUIRED, 'Show this many recent events first', '10')
            ->addOption('json', null, InputOption::VALUE_NONE, 'One JSON object per line');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            $filters = EventQuery::filtersFromInput(
                $input->getOption('severity'),
                $input->getOption('type'),
                $input->getOption('module'),
                null
            );
        } catch (\InvalidArgumentException $e) {
            $output->writeln('<error>' . $e->getMessage() . '</error>');
            return Cli::RETURN_FAILURE;
        }

        $json = (bool) $input->getOption('json');
        $lastId = $this->query->latestId();
        $recent = (int) $input->getOption('lines');
        if ($recent > 0) {
            $rows = array_reverse($this->query->fetch($filters + ['through_id' => $lastId], $recent));
            $this->write($output, $rows, $json);
        }

        $running = true;
        if (function_exists('pcntl_signal')) {
            pcntl_async_signals(true);
            pcntl_signal(SIGINT, function () use (&$running) {
                $running = false;
            });
        }

        while ($running) {
            sleep(self::POLL_SECONDS);
            $rows = $this->query->fetchAfter($lastId, $filters);
            if ($rows) {
                $this->write($output, $rows, $json);
                $lastId = (int) end($rows)['event_id'];
            }
        }

        return Cli::RETURN_SUCCESS;
    }

    private function write(OutputInterface $output, array $rows, bool $json): void
    {
        foreach ($rows as $row) {
            $output->writeln($json ? EventQuery::toJson($row) : EventQuery::toLine($row), OutputInterface::OUTPUT_RAW);
        }
    }
}
