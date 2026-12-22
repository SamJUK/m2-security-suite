<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Setup\Patch\Data;

use Magento\Framework\Setup\ModuleDataSetupInterface;
use Magento\Framework\Setup\Patch\DataPatchInterface;

/**
 * Tables of the carding, checkout-integrity and traffic modules this package replaces. Their
 * config and cron history go in base's DeleteRetiredSuiteSettings. Their rows in
 * samjuk_security_events stay.
 */
class DropRetiredTables implements DataPatchInterface
{
    private const TABLES = [
        'samjuk_security_carding_signature',
        'samjuk_security_carding_attempt',
        'samjuk_security_address_fingerprint',
        'samjuk_security_checkout_integrity',
        'samjuk_security_guest_order_tracking',
        'samjuk_security_refund_tracking',
        'samjuk_security_traffic_request',
        'samjuk_security_traffic_baseline',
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
