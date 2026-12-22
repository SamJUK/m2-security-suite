<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Setup\Patch\Data;

use Magento\Framework\Setup\ModuleDataSetupInterface;
use Magento\Framework\Setup\Patch\DataPatchInterface;

/**
 * Hash tables of the admin-user, role, integration and config modules this package replaces
 * (2fa-audit had none). Their schema whitelists left with them, so declarative schema never
 * drops these. Pending cron rows for their jobs go too.
 */
class DropRetiredTables implements DataPatchInterface
{
    private const TABLES = [
        'samjuk_security_adminuser_hash',
        'samjuk_security_role_hash',
        'samjuk_security_integration_hash',
        'samjuk_security_config_hash',
        'samjuk_security_config_history',
    ];
    private const CRON_JOBS = [
        'samjuk_security_admin_user_scan',
        'samjuk_security_role_scan',
        'samjuk_security_integration_scan',
        'samjuk_security_scan_config',
        'samjuk_security_2fa_check_compliance',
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
        $connection->delete(
            $this->setup->getTable('cron_schedule'),
            ['job_code IN (?)' => self::CRON_JOBS, 'status = ?' => 'pending']
        );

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
