<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityAudit\Service\ActorResolver;
use SamJUK\SecurityAudit\Service\Auditor;
use SamJUK\SecurityBase\Service\SecurityEventService;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

class BaselineCommand extends Command
{
    public function __construct(
        private readonly Auditor $auditor,
        private readonly SecurityEventService $events,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:audit:baseline')
            ->setDescription('Accept the current database state as the audit snapshot (open drifts stay open)')
            ->addOption('type', 't', InputOption::VALUE_REQUIRED, 'Only this entity type');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $type = $input->getOption('type') ?: null;
        try {
            $counts = $this->auditor->baseline($type);
        } catch (\InvalidArgumentException $e) {
            $output->writeln('<error>' . $e->getMessage() . '</error>');
            return Cli::RETURN_FAILURE;
        }

        $actor = 'cli:' . ActorResolver::cliUser();
        $summary = self::formatCounts($counts);
        $this->events->high(
            'audit.baseline.reset',
            Auditor::MODULE,
            sprintf('Audit baseline reset by %s: %s', $actor, $summary),
            null,
            null,
            ['counts' => $counts, 'actor' => ['username' => $actor, 'via' => ActorResolver::VIA_CLI]]
        );
        $output->writeln('<info>Baseline taken:</info> ' . $summary);

        return Cli::RETURN_SUCCESS;
    }

    public static function formatCounts(array $counts): string
    {
        return implode(', ', array_map(fn ($type, $count) => $type . '=' . $count, array_keys($counts), $counts));
    }
}
