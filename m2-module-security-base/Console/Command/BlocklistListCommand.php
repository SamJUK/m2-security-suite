<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityBase\Api\Data\BlocklistEntryInterface;
use SamJUK\SecurityBase\Service\BlocklistService;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Helper\Table;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * List blocklist entries
 */
class BlocklistListCommand extends Command
{
    private const OPTION_TYPE = 'type';

    public function __construct(
        private readonly BlocklistService $blocklistService,
        ?string $name = null
    ) {
        parent::__construct($name);
    }

    /**
     * @inheritdoc
     */
    protected function configure(): void
    {
        $this->setName('security:blocklist:list')
            ->setDescription('List security blocklist entries')
            ->addOption(
                self::OPTION_TYPE,
                't',
                InputOption::VALUE_OPTIONAL,
                'Filter by type: IP, USER_AGENT, EMAIL_DOMAIN, or ADDRESS_HASH'
            );
    }

    /**
     * @inheritdoc
     */
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $type = $input->getOption(self::OPTION_TYPE);
        if ($type) {
            $type = strtoupper($type);
        }

        try {
            $data = $this->blocklistService->export($type);
            $entries = $data['entries'];

            if (empty($entries)) {
                $output->writeln('<comment>No blocklist entries found</comment>');
                return Cli::RETURN_SUCCESS;
            }

            $output->writeln(sprintf('<info>Blocklist entries: %d</info>', count($entries)));
            $output->writeln('');

            $table = new Table($output);
            $table->setHeaders(['Type', 'Value', 'Reason', 'Source', 'Active', 'Expires']);

            foreach ($entries as $entry) {
                $table->addRow([
                    $entry['type'],
                    $this->truncate($entry['value'], 40),
                    $this->truncate($entry['reason'] ?? 'N/A', 30),
                    $entry['source_module'] ?? 'N/A',
                    $entry['is_active'] ? 'Yes' : 'No',
                    $entry['expires_at'] ?? 'Never',
                ]);
            }

            $table->render();

            return Cli::RETURN_SUCCESS;
        } catch (\Exception $e) {
            $output->writeln('<error>Failed to list entries: ' . $e->getMessage() . '</error>');
            return Cli::RETURN_FAILURE;
        }
    }

    /**
     * Truncate string for display
     */
    private function truncate(string $string, int $maxLength): string
    {
        if (strlen($string) <= $maxLength) {
            return $string;
        }
        return substr($string, 0, $maxLength - 3) . '...';
    }
}
