<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Console\Command;

use Magento\Framework\Console\Cli;
use SamJUK\SecurityBase\Api\Data\BlocklistEntryInterface;
use SamJUK\SecurityBase\Service\BlocklistService;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Remove entry from blocklist via CLI
 */
class BlocklistRemoveCommand extends Command
{
    private const OPTION_TYPE = 'type';
    private const OPTION_VALUE = 'value';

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
        $this->setName('security:blocklist:remove')
            ->setDescription('Remove an entry from the security blocklist')
            ->addOption(
                self::OPTION_TYPE,
                't',
                InputOption::VALUE_REQUIRED,
                'Block type: IP, USER_AGENT, EMAIL_DOMAIN, or ADDRESS_HASH'
            )
            ->addOption(
                self::OPTION_VALUE,
                null,
                InputOption::VALUE_REQUIRED,
                'Value to unblock'
            );
    }

    /**
     * @inheritdoc
     */
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $type = strtoupper($input->getOption(self::OPTION_TYPE) ?? '');
        $value = $input->getOption(self::OPTION_VALUE);

        // Validate type
        $validTypes = [
            BlocklistEntryInterface::TYPE_IP,
            BlocklistEntryInterface::TYPE_USER_AGENT,
            BlocklistEntryInterface::TYPE_EMAIL_DOMAIN,
            BlocklistEntryInterface::TYPE_ADDRESS_HASH,
        ];

        if (!in_array($type, $validTypes, true)) {
            $output->writeln('<error>Invalid type. Must be one of: ' . implode(', ', $validTypes) . '</error>');
            return Cli::RETURN_FAILURE;
        }

        if (!$value) {
            $output->writeln('<error>Please specify the value with --value option</error>');
            return Cli::RETURN_FAILURE;
        }

        try {
            $removed = $this->blocklistService->removeFromBlocklist($type, $value);

            if ($removed) {
                $output->writeln(sprintf(
                    '<info>Successfully removed from blocklist: %s = %s</info>',
                    $type,
                    $value
                ));
                return Cli::RETURN_SUCCESS;
            } else {
                $output->writeln('<comment>Entry not found in blocklist</comment>');
                return Cli::RETURN_SUCCESS;
            }
        } catch (\Exception $e) {
            $output->writeln('<error>Failed to remove entry: ' . $e->getMessage() . '</error>');
            return Cli::RETURN_FAILURE;
        }
    }
}
