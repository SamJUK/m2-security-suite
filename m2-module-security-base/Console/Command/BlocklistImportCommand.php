<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Console\Command;

use Magento\Framework\Console\Cli;
use Magento\Framework\Filesystem\Driver\File as FileDriver;
use SamJUK\SecurityBase\Service\BlocklistService;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Import blocklist from JSON file
 */
class BlocklistImportCommand extends Command
{
    private const OPTION_FILE = 'file';
    private const OPTION_REPLACE = 'replace';

    public function __construct(
        private readonly BlocklistService $blocklistService,
        private readonly FileDriver $fileDriver,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    /**
     * @inheritdoc
     */
    protected function configure(): void
    {
        $this->setName('security:blocklist:import')
            ->setDescription('Import blocklist entries from a JSON file')
            ->addOption(
                self::OPTION_FILE,
                'f',
                InputOption::VALUE_REQUIRED,
                'Input file path'
            )
            ->addOption(
                self::OPTION_REPLACE,
                'r',
                InputOption::VALUE_NONE,
                'Replace existing entries instead of merging'
            );
    }

    /**
     * @inheritdoc
     */
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $filePath = $input->getOption(self::OPTION_FILE);
        $replace = $input->getOption(self::OPTION_REPLACE);

        if (!$filePath) {
            $output->writeln('<error>Please specify the file path with --file option</error>');
            return Cli::RETURN_FAILURE;
        }

        try {
            if (!$this->fileDriver->isExists($filePath)) {
                $output->writeln('<error>File not found: ' . $filePath . '</error>');
                return Cli::RETURN_FAILURE;
            }

            $output->writeln('<info>Importing blocklist from ' . $filePath . '...</info>');

            $json = $this->fileDriver->fileGetContents($filePath);
            $data = json_decode($json);

            if ($data === null) {
                $output->writeln('<error>Invalid JSON in file</error>');
                return Cli::RETURN_FAILURE;
            }

            if (!isset($data->entries)) {
                $output->writeln('<error>Invalid blocklist format: missing "entries" key</error>');
                return Cli::RETURN_FAILURE;
            }

            if (!is_array($data->entries)) {
                throw new \InvalidArgumentException('Expected a list of blocklist entries.');
            }
            $data->entries = array_map(static fn ($row) => (array) $row, $data->entries);
            $merge = !$replace;
            $imported = $this->blocklistService->import((array) $data, $merge);

            $output->writeln(sprintf(
                '<info>Successfully imported %d entries (mode: %s)</info>',
                $imported,
                $merge ? 'merge' : 'replace'
            ));

            return Cli::RETURN_SUCCESS;
        } catch (\Exception $e) {
            $output->writeln('<error>Import failed: ' . $e->getMessage() . '</error>');
            return Cli::RETURN_FAILURE;
        }
    }
}
