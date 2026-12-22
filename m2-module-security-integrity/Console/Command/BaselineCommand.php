<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityIntegrity\Service\EventLogger;
use SamJUK\SecurityIntegrity\Service\Manifest;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class BaselineCommand extends Command
{
    public function __construct(
        private readonly Manifest $manifest,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:integrity:baseline')
            ->setDescription('Record the watched files as they are now. Run after every deploy.')
            ->addOption('paths', null, InputOption::VALUE_REQUIRED, 'Comma-separated paths or globs to rebaseline instead of everything');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $paths = (string) $input->getOption('paths');
        $globs = $paths === '' ? null : array_values(array_filter(array_map('trim', explode(',', $paths))));

        $counts = $this->manifest->baseline($globs, EventLogger::cliUser());
        $output->writeln(sprintf(
            '<info>Baseline %s:</info> %d files (%d under vendor/)',
            $globs === null ? 'established' : 'updated',
            $counts['files'],
            $counts['vendor']
        ));
        if ($counts['open_drift'] > 0) {
            $output->writeln(sprintf(
                '<comment>%d open drift(s) stay open: review them in admin or with bin/magento security:integrity:drift --open.</comment>',
                $counts['open_drift']
            ));
        }
        return Cli::RETURN_SUCCESS;
    }
}
