<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Setup\Patch\Data;

use Magento\Framework\Setup\ModuleDataSetupInterface;
use Magento\Framework\Setup\Patch\DataPatchInterface;

/**
 * Hash tables of the cms and email modules this package replaces (admin-audit had none). Every
 * cron_schedule row of their jobs goes too, or the history would show up as unknown job codes.
 */
class DropRetiredContentTables implements DataPatchInterface
{
    private const TABLES = [
        'samjuk_security_cms_page_hash',
        'samjuk_security_cms_block_hash',
        'samjuk_security_email_hash',
    ];
    private const CRON_JOBS = [
        'samjuk_security_scan_cms_pages',
        'samjuk_security_scan_cms_blocks',
        'samjuk_security_scan_email_templates',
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
        $connection->delete($this->setup->getTable('cron_schedule'), ['job_code IN (?)' => self::CRON_JOBS]);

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
