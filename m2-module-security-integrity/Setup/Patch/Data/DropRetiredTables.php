<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Setup\Patch\Data;

use Magento\Framework\Setup\ModuleDataSetupInterface;
use Magento\Framework\Setup\Patch\DataPatchInterface;

/**
 * Tables of the file and upload modules this package replaces. Their config and cron history go
 * in base's DeleteRetiredSuiteSettings, before audit's baseline. The old var/security/quarantine
 * directory is left for someone to review.
 */
class DropRetiredTables implements DataPatchInterface
{
    private const TABLES = [
        'samjuk_security_upload_quarantine',
        'samjuk_security_upload_scan',
        'samjuk_security_file_hash',
    ];

    public function __construct(
        private readonly ModuleDataSetupInterface $setup
    ) {
    }

    public function apply(): self
    {
        $connection = $this->setup->getConnection();
        foreach (self::TABLES as $table) {
            $table = $this->setup->getTable($table);
            if ($connection->isTableExists($table)) {
                $connection->dropTable($table);
            }
        }

        return $this;
    }

    public static function getDependencies(): array
    {
        return [];
    }

    public function getAliases(): array
    {
        return [];
    }
}
