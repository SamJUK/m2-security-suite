<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Setup\Patch\Data;

use Magento\Framework\Setup\ModuleDataSetupInterface;
use Magento\Framework\Setup\Patch\DataPatchInterface;

/**
 * Tables left behind by removed modules (trends, geomap, threejs, api-monitor). Their
 * schema whitelists went with them, so declarative schema will never drop them.
 * samjuk_security_api_allowed_ips is still declared by the webapi module and is kept.
 */
class DropOrphanTables implements DataPatchInterface
{
    private const TABLES = [
        'samjuk_security_metrics_daily',
        'samjuk_security_metrics_hourly',
        'samjuk_security_geo_cache',
        'samjuk_security_api_log',
        'samjuk_security_api_baseline',
        'samjuk_security_api_hourly_stats',
    ];
    private const PATTERNS = ['samjuk_security_globe_%'];

    public function __construct(
        private readonly ModuleDataSetupInterface $setup
    ) {
    }

    public function apply(): self
    {
        $connection = $this->setup->getConnection();
        $tables = array_map(fn (string $table) => $this->setup->getTable($table), self::TABLES);
        foreach (self::PATTERNS as $pattern) {
            $tables = array_merge($tables, $connection->fetchCol('SHOW TABLES LIKE ?', [$this->setup->getTable($pattern)]));
        }

        foreach (array_unique($tables) as $table) {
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
