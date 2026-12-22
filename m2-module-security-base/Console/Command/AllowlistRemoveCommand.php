<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Console\Command;

use Magento\Framework\Console\Cli;
use Magento\Framework\Exception\NoSuchEntityException;
use SamJUK\SecurityBase\Model\AllowlistRepository;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class AllowlistRemoveCommand extends Command
{
    public function __construct(
        private readonly AllowlistRepository $repository,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:allowlist:remove')
            ->setDescription('Remove an IP or CIDR from the allowlist')
            ->addOption('value', null, InputOption::VALUE_REQUIRED, 'IP address or CIDR as listed');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $value = (string) $input->getOption('value');
        try {
            $this->repository->delete($this->repository->getByValue($value));
        } catch (NoSuchEntityException) {
            $output->writeln(sprintf('<comment>%s is not on the allowlist</comment>', $value));
            return Cli::RETURN_FAILURE;
        }

        $output->writeln(sprintf('<info>Removed %s from the allowlist</info>', $value));
        return Cli::RETURN_SUCCESS;
    }
}
