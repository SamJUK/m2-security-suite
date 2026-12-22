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
 * Export blocklist to JSON file
 */
class BlocklistExportCommand extends Command
{
    private const OPTION_FILE = 'file';
    private const OPTION_TYPE = 'type';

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
        $this->setName('security:blocklist:export')
            ->setDescription('Export blocklist entries to a JSON file')
            ->addOption(
                self::OPTION_FILE,
                'f',
                InputOption::VALUE_REQUIRED,
                'Output file path',
                'var/security_blocklist.json'
            )
            ->addOption(
                self::OPTION_TYPE,
                't',
                InputOption::VALUE_OPTIONAL,
                'Filter by type (IP, USER_AGENT, EMAIL_DOMAIN, ADDRESS_HASH)'
            );
    }

    /**
     * @inheritdoc
     */
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $filePath = $input->getOption(self::OPTION_FILE);
        $type = $input->getOption(self::OPTION_TYPE);

        try {
            $output->writeln('<info>Exporting blocklist...</info>');

            $data = $this->blocklistService->export($type);

            $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
            $this->fileDriver->filePutContents($filePath, $json);

            $output->writeln(sprintf(
                '<info>Successfully exported %d entries to %s</info>',
                $data['total_count'],
                $filePath
            ));

            return Cli::RETURN_SUCCESS;
        } catch (\Exception $e) {
            $output->writeln('<error>Export failed: ' . $e->getMessage() . '</error>');
            return Cli::RETURN_FAILURE;
        }
    }
}
