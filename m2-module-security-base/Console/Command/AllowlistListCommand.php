<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityBase\Model\AllowlistRepository;
use SamJUK\SecurityBase\Model\Config;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class AllowlistListCommand extends Command
{
    public function __construct(
        private readonly AllowlistRepository $repository,
        private readonly Config $config,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:allowlist:list')
            ->setDescription('List allowlisted addresses, including the built-in ones');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $table = new Table($output);
        $table->setHeaders(['Source', 'Value', 'Reason', 'Active']);

        $table->addRow(['built-in', 'loopback, RFC1918, link-local, CGNAT, IPv6 ULA', 'reserved ranges', 'Yes']);
        foreach ($this->config->getTrustedProxies() as $proxy) {
            $table->addRow(['config', $proxy, 'trusted proxy', 'Yes']);
        }
        foreach ($this->config->getAdminIps() as $ip) {
            $table->addRow(['config', $ip, 'admin IP', 'Yes']);
        }
        foreach ($this->repository->getAll() as $entry) {
            $table->addRow(['#' . $entry->getId(), $entry->getValue(), (string) $entry->getReason(), $entry->isActive() ? 'Yes' : 'No']);
        }
        $table->render();

        $output->writeln(sprintf(
            'Search engine crawler verification: %s',
            $this->config->isSearchEngineVerificationEnabled() ? 'on' : 'off'
        ));
        return Cli::RETURN_SUCCESS;
    }
}
