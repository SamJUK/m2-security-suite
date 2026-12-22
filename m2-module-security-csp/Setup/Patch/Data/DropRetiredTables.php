<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Setup\Patch\Data;

use Magento\Framework\Setup\ModuleDataSetupInterface;
use Magento\Framework\Setup\Patch\DataPatchInterface;

/**
 * The per-page violation table and the script-src allowlist baseline are replaced by the origin,
 * report, page baseline and script tables. Old events in samjuk_security_events stay.
 */
class DropRetiredTables implements DataPatchInterface
{
    private const TABLES = ['samjuk_security_csp_violation', 'samjuk_security_csp_baseline'];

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
