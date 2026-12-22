<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityBase\Service\SelfWatch\HealthCheck;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class HealthCommand extends Command
{
    public function __construct(
        private readonly HealthCheck $healthCheck,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:health')
            ->setDescription('Check that the security suite is enabled, alerting, running its cron and keeping its log intact');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $results = $this->healthCheck->run();

        $table = new Table($output);
        $table->setHeaders(['Check', 'Status', 'Detail']);
        foreach ($results as $result) {
            $tag = match ($result['status']) {
                HealthCheck::FAIL => 'error',
                HealthCheck::WARN => 'comment',
                default => 'info',
            };
            $table->addRow([$result['check'], sprintf('<%s>%s</%1$s>', $tag, $result['status']), $result['detail']]);
        }
        $table->render();

        $failed = count(array_filter($results, fn (array $r) => $r['status'] === HealthCheck::FAIL));
        $output->writeln($failed ? sprintf('<error>%d check(s) failed</error>', $failed) : '<info>Healthy</info>');
        return $failed ? Cli::RETURN_FAILURE : Cli::RETURN_SUCCESS;
    }
}
