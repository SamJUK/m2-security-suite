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
 * Add entry to blocklist via CLI
 */
class BlocklistAddCommand extends Command
{
    private const OPTION_TYPE = 'type';
    private const OPTION_VALUE = 'value';
    private const OPTION_REASON = 'reason';
    private const OPTION_EXPIRES = 'expires';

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
        $this->setName('security:blocklist:add')
            ->setDescription('Add an entry to the security blocklist')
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
                'Value to block'
            )
            ->addOption(
                self::OPTION_REASON,
                'r',
                InputOption::VALUE_OPTIONAL,
                'Reason for blocking',
                'Added via CLI'
            )
            ->addOption(
                self::OPTION_EXPIRES,
                'e',
                InputOption::VALUE_OPTIONAL,
                'Expiration datetime (ISO 8601 format) or relative time (e.g., "+1 hour", "+7 days")'
            );
    }

    /**
     * @inheritdoc
     */
    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $type = strtoupper($input->getOption(self::OPTION_TYPE) ?? '');
        $value = $input->getOption(self::OPTION_VALUE);
        $reason = $input->getOption(self::OPTION_REASON);
        $expires = $input->getOption(self::OPTION_EXPIRES);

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

        // Parse expiration
        $expiresAt = null;
        if ($expires) {
            $timestamp = strtotime($expires);
            if ($timestamp === false) {
                $output->writeln('<error>Invalid expiration format</error>');
                return Cli::RETURN_FAILURE;
            }
            $expiresAt = date('Y-m-d H:i:s', $timestamp);
        }

        try {
            $entry = $this->blocklistService->addToBlocklist(
                $type,
                $value,
                $reason,
                'SecurityBase',
                $expiresAt
            );

            if ($entry === false) {
                $output->writeln(sprintf(
                    '<error>Refused: %s is invalid, allowlisted or in a reserved range and is never blocked</error>',
                    $value
                ));
                return Cli::RETURN_FAILURE;
            }

            $output->writeln('<info>Successfully added to blocklist:</info>');
            $output->writeln(sprintf('  Type: %s', $type));
            $output->writeln(sprintf('  Value: %s', $entry->getValue()));
            $output->writeln(sprintf('  Reason: %s', $reason));
            $output->writeln(sprintf('  Expires: %s', $expiresAt ?? 'Never'));
            $output->writeln(sprintf('  ID: %d', $entry->getBlocklistId()));

            return Cli::RETURN_SUCCESS;
        } catch (\Exception $e) {
            $output->writeln('<error>Failed to add entry: ' . $e->getMessage() . '</error>');
            return Cli::RETURN_FAILURE;
        }
    }
}
