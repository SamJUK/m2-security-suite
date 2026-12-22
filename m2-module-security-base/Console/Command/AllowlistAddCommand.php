<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityBase\Model\AllowlistRepository;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class AllowlistAddCommand extends Command
{
    public function __construct(
        private readonly AllowlistRepository $repository,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:allowlist:add')
            ->setDescription('Add an IP or CIDR to the allowlist (never blocked)')
            ->addOption('value', null, InputOption::VALUE_REQUIRED, 'IP address or CIDR, IPv4 or IPv6')
            ->addOption('reason', 'r', InputOption::VALUE_REQUIRED, 'Why this address is trusted', 'Added via CLI');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $value = (string) $input->getOption('value');
        if ($value === '') {
            $output->writeln('<error>Specify the address with --value</error>');
            return Cli::RETURN_FAILURE;
        }

        try {
            $entry = $this->repository->add($value, (string) $input->getOption('reason'));
        } catch (\Exception $e) {
            $output->writeln('<error>' . $e->getMessage() . '</error>');
            return Cli::RETURN_FAILURE;
        }

        $output->writeln(sprintf('<info>Allowlisted %s (id %d)</info>', $entry->getValue(), $entry->getId()));
        return Cli::RETURN_SUCCESS;
    }
}
