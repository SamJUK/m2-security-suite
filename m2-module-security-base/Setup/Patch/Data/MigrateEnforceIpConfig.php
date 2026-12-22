<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Setup\Patch\Data;

use Magento\Framework\Setup\ModuleDataSetupInterface;
use Magento\Framework\Setup\Patch\DataPatchInterface;

/**
 * samjuk_security/blocklist/enforce_ip=1 becomes enforce_mode=block on the storefront only.
 * Admin and API enforcement are left for the operator to opt into.
 */
class MigrateEnforceIpConfig implements DataPatchInterface
{
    private const OLD_PATH = 'samjuk_security/blocklist/enforce_ip';

    public function __construct(
        private readonly ModuleDataSetupInterface $setup
    ) {
    }

    public function apply(): self
    {
        $connection = $this->setup->getConnection();
        $table = $this->setup->getTable('core_config_data');

        $enabled = $connection->fetchOne(
            $connection->select()->from($table, ['value'])
                ->where('path = ?', self::OLD_PATH)
                ->where('scope = ?', 'default')
        );

        if ((string) $enabled === '1') {
            foreach ([
                'samjuk_security/blocklist/enforce_mode' => 'block',
                'samjuk_security/blocklist/enforce_frontend' => '1',
            ] as $path => $value) {
                $connection->insertOnDuplicate(
                    $table,
                    ['scope' => 'default', 'scope_id' => 0, 'path' => $path, 'value' => $value],
                    ['value']
                );
            }
        }

        $connection->delete($table, ['path = ?' => self::OLD_PATH]);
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
