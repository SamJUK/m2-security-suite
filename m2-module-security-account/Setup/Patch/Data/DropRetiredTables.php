<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Setup\Patch\Data;

use Magento\Framework\Setup\ModuleDataSetupInterface;
use Magento\Framework\Setup\Patch\DataPatchInterface;

/**
 * Tables of the login and customer-account modules this package replaces. Their config and cron
 * history go in base's DeleteRetiredSuiteSettings. Their rows in samjuk_security_events stay.
 */
class DropRetiredTables implements DataPatchInterface
{
    private const TABLES = [
        'samjuk_security_login_attempt',
        'samjuk_security_login_location',
        'samjuk_security_admin_device',
        'samjuk_security_account_activity',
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
