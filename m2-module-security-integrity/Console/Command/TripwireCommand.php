<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Console\Command;

use Magento\Framework\Console\Cli;
use Magento\Framework\Exception\LocalizedException;
use SamJUK\SecurityIntegrity\Model\Config;
use SamJUK\SecurityIntegrity\Service\EventLogger;
use SamJUK\SecurityIntegrity\Service\Tripwire;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class TripwireCommand extends Command
{
    public function __construct(
        private readonly Tripwire $tripwire,
        private readonly Config $config,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:integrity:tripwire')
            ->setDescription('Look for executable files where Magento never writes one (pub/media, pub/static, var/*, app/etc)')
            ->addOption('acknowledge', null, InputOption::VALUE_REQUIRED, 'Mark this reported path as known')
            ->addOption('note', null, InputOption::VALUE_REQUIRED, 'Why the acknowledged file is expected');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        if ($path = (string) $input->getOption('acknowledge')) {
            try {
                $this->tripwire->acknowledge($path, (string) $input->getOption('note'), EventLogger::cliUser());
            } catch (LocalizedException $e) {
                $output->writeln('<error>' . $e->getMessage() . '</error>');
                return Cli::RETURN_FAILURE;
            }
            $output->writeln(sprintf('<info>Acknowledged</info> %s', $path));
            return Cli::RETURN_SUCCESS;
        }

        $mode = $this->config->getTripwireMode();
        if ($mode === Config::MODE_OFF) {
            $output->writeln('<comment>Tripwire mode is off; running in log mode because it was asked for.</comment>');
        }

        $result = $this->tripwire->run();
        foreach ($result['hits'] as $hit) {
            $output->writeln(sprintf(
                '%-8s %-12s %-20s %s%s',
                $hit['severity'],
                $hit['status'] . ($hit['alerted'] ? '*' : ''),
                $hit['reason'],
                $hit['path'],
                $hit['quarantined_to'] ? ' -> ' . $hit['quarantined_to'] : ''
            ), OutputInterface::OUTPUT_RAW);
        }
        $output->writeln(sprintf(
            '<info>%d hit(s), %d file(s) checked in %ss, mode %s</info>%s%s',
            count($result['hits']),
            $result['scanned'],
            $result['seconds'],
            $mode,
            $result['unreadable'] ? sprintf(', %d unreadable skipped', count($result['unreadable'])) : '',
            $result['timed_out'] ? ' <error>stopped at the time limit</error>' : ''
        ));
        $output->writeln('<comment>* = event raised this run</comment>');

        return $result['timed_out'] || $result['unreadable'] ? Cli::RETURN_FAILURE : Cli::RETURN_SUCCESS;
    }
}
