<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Console\Command;

use SamJUK\SecurityBase\Service\Deployment;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class DeployCommand extends Command
{
    public function __construct(private readonly Deployment $deployment)
    {
        parent::__construct('security:deploy');
    }

    protected function configure(): void
    {
        $this->setDescription('Record a trusted release after rollout.')
            ->addOption('revision', null, InputOption::VALUE_REQUIRED, 'Immutable image reference or commit')
            ->addOption('environment', null, InputOption::VALUE_REQUIRED, 'Deployment environment')
            ->addOption('refresh', null, InputOption::VALUE_REQUIRED, 'Optional baseline scope, e.g. composer');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $uid = function_exists('posix_geteuid') ? posix_geteuid() : null;
        $user = $uid !== null && function_exists('posix_getpwuid') ? posix_getpwuid($uid) : false;
        $changed = $this->deployment->record(
            (string) $input->getOption('revision'),
            (string) $input->getOption('environment'),
            (string) $input->getOption('refresh'),
            'cli:' . ($user['name'] ?? $uid ?? 'unknown')
        );
        $output->writeln($changed ? 'Deployment recorded.' : 'Release already recorded. No changes.');
        return Command::SUCCESS;
    }
}
