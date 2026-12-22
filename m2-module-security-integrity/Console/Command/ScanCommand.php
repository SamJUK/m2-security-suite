<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityIntegrity\Service\Scanner;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

class ScanCommand extends Command
{
    public function __construct(
        private readonly Scanner $scanner,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    protected function configure(): void
    {
        $this->setName('security:integrity:scan')
            ->setDescription('Compare watched files with the manifest and reconcile composer packages; never moves the baseline');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $result = $this->scanner->scan();
        $manifest = $result['manifest'];
        if (!$manifest['baseline']) {
            $output->writeln('<error>No manifest yet. Run bin/magento security:integrity:baseline first.</error>');
        }
        if ($manifest['unreadable']) {
            $output->writeln(sprintf('<error>Incomplete scan. %d unreadable paths.</error>', $manifest['unreadable']));
        }
        if (!$result['packages_complete']) {
            $output->writeln('<error>Incomplete package scan. Check Composer metadata and vendor file permissions.</error>');
        }
        foreach ($manifest['changes'] as $change) {
            $output->writeln(sprintf('file     %-8s %s', $change['kind'], $change['path']), OutputInterface::OUTPUT_RAW);
        }
        foreach ($result['packages'] as $finding) {
            $output->writeln(sprintf('package  %-10s %-8s %s  %s', $finding['kind'], $finding['severity'], $finding['path'], $finding['message']), OutputInterface::OUTPUT_RAW);
        }
        $output->writeln(sprintf(
            '<info>%d file change(s), %d package finding(s), %d new drift row(s)</info>%s',
            count($manifest['changes']),
            count($result['packages']),
            $manifest['recorded'] + $result['packages_recorded'],
            $manifest['deploy'] ? sprintf(' <comment>deploy detected, %d rebaselined</comment>', count($manifest['rebaselined'])) : ''
        ));
        return $manifest['baseline'] && !$manifest['unreadable'] && $result['packages_complete'] ? Cli::RETURN_SUCCESS : Cli::RETURN_FAILURE;
    }
}
