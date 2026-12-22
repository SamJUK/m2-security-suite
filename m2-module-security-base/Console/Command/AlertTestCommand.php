<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\Alert\ChannelPool;
use SamJUK\SecurityBase\Service\Alert\EventSnapshot;
use SamJUK\SecurityBase\Service\Alert\JsonlExporter;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Sends straight to the channel, bypassing queue, threshold and cap, so a broken
 * destination shows up here rather than during an incident.
 */
class AlertTestCommand extends Command
{
    private const JSONL = 'jsonl';

    public function __construct(
        private readonly ChannelPool $channels,
        private readonly JsonlExporter $jsonl,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:alert:test')
            ->setDescription('Send a test alert to every enabled channel, or to one channel')
            ->addOption('channel', null, InputOption::VALUE_REQUIRED, 'email, slack, webhook or jsonl');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $only = $input->getOption('channel');
        $known = array_merge(array_keys($this->channels->all()), [self::JSONL]);
        if ($only !== null && !in_array($only, $known, true)) {
            $output->writeln(sprintf('<error>Unknown channel "%s". Use one of: %s</error>', $only, implode(', ', $known)));
            return Cli::RETURN_FAILURE;
        }

        $event = EventSnapshot::synthetic(
            'alert.test',
            Severity::INFO,
            sprintf('Test alert from security:alert:test on %s', gethostname() ?: 'unknown host')
        );

        $failed = false;
        $sent = 0;

        if ($only === self::JSONL || ($only === null && $this->jsonl->isEnabled())) {
            try {
                $this->jsonl->write($event);
                $output->writeln(sprintf('<info>jsonl: appended to %s</info>', $this->jsonl->getPath()));
                $sent++;
            } catch (\Throwable $e) {
                $output->writeln('<error>jsonl: ' . $e->getMessage() . '</error>');
                $failed = true;
            }
        }

        foreach ($this->channels->all() as $code => $channel) {
            if (($only !== null && $only !== $code) || ($only === null && !$channel->isEnabled())) {
                continue;
            }
            if (!$channel->isConfigured()) {
                $output->writeln(sprintf('<comment>%s: no destination configured</comment>', $code));
                $failed = true;
                continue;
            }

            try {
                $channel->send($channel->buildPayload($event));
                $output->writeln(sprintf('<info>%s: sent</info>', $code));
                $sent++;
            } catch (\Throwable $e) {
                $output->writeln(sprintf('<error>%s: %s</error>', $code, $e->getMessage()));
                $failed = true;
            }
        }

        if ($sent === 0 && !$failed) {
            $output->writeln('<comment>No alert channels are enabled.</comment>');
        }

        return $failed ? Cli::RETURN_FAILURE : Cli::RETURN_SUCCESS;
    }
}
