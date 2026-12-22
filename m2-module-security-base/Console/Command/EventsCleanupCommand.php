<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityBase\Cron\RetentionCleanup;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class EventsCleanupCommand extends Command
{
    private const OPTION_DRY_RUN = 'dry-run';

    public function __construct(
        private readonly RetentionCleanup $retentionCleanup,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:events:cleanup')
            ->setDescription('Clean up expired security events and blocklist entries')
            ->addOption(
                self::OPTION_DRY_RUN,
                'd',
                InputOption::VALUE_NONE,
                'Show how many events would be deleted without deleting them'
            );
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $dryRun = (bool) $input->getOption(self::OPTION_DRY_RUN);

        $output->writeln($dryRun ? '<info>Events that would be deleted:</info>' : '<info>Retention settings:</info>');
        foreach ($this->retentionCleanup->preview() as $severity => ['days' => $days, 'count' => $count]) {
            if ($count === null) {
                $output->writeln(sprintf('  %s: retention disabled, kept forever', $severity));
                continue;
            }
            $output->writeln($dryRun
                ? sprintf('  %s: %d older than %d days', $severity, $count, $days)
                : sprintf('  %s: %d days', $severity, $days));
        }

        if ($dryRun) {
            return Cli::RETURN_SUCCESS;
        }

        $this->retentionCleanup->clean();
        $output->writeln('<info>Cleanup completed</info>');

        return Cli::RETURN_SUCCESS;
    }
}
