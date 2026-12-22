<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityBase\Service\EventChainVerifier;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class EventsVerifyCommand extends Command
{
    public function __construct(
        private readonly EventChainVerifier $verifier,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:events:verify')
            ->setDescription('Verify the security event hash chain and report the first break')
            ->addOption('from-id', null, InputOption::VALUE_REQUIRED, 'Start at this event id (trusted as the anchor)')
            ->addOption('last', null, InputOption::VALUE_REQUIRED, 'Only check the newest N events');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $result = $this->verifier->verify(
            $input->getOption('from-id') !== null ? (int) $input->getOption('from-id') : null,
            $input->getOption('last') !== null ? (int) $input->getOption('last') : null
        );

        $output->writeln(sprintf(
            'Checked %d events (ids %s to %s).',
            $result['checked'],
            $result['first_id'] ?? '-',
            $result['last_id'] ?? '-'
        ));

        if ($result['gaps']) {
            $unlinked = count(array_filter($result['gaps'], fn (array $gap) => !$gap['linked']));
            $output->writeln(sprintf(
                '<comment>%d gap(s) in event ids (%d where the link could not be checked). Retention deletes rows by severity, so gaps are expected; compare against your exported copy if in doubt.</comment>',
                count($result['gaps']),
                $unlinked
            ));
            if ($output->isVerbose()) {
                foreach ($result['gaps'] as $gap) {
                    $output->writeln(sprintf('  after #%d next #%d%s', $gap['after'], $gap['next'], $gap['linked'] ? ' (linked)' : ''));
                }
            }
        }

        if ($result['break'] !== null) {
            $output->writeln(sprintf(
                '<error>Chain broken at event #%d: %s</error>',
                $result['break']['event_id'],
                $result['break']['reason']
            ));
            return Cli::RETURN_FAILURE;
        }

        $output->writeln('<info>Chain intact.</info>');
        return Cli::RETURN_SUCCESS;
    }
}
