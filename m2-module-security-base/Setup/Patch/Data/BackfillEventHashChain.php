<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Setup\Patch\Data;

use Magento\Framework\Setup\ModuleDataSetupInterface;
use Magento\Framework\Setup\Patch\DataPatchInterface;
use SamJUK\SecurityBase\Model\EventHasher;
use SamJUK\SecurityBase\Service\SecurityEventService;

/**
 * Normalises module names on existing rows, then chains them. Rows written before this
 * patch are only as trustworthy as the database was at install time.
 */
class BackfillEventHashChain implements DataPatchInterface
{
    private const BATCH = 1000;

    public function __construct(
        private readonly ModuleDataSetupInterface $setup
    ) {
    }

    public function apply(): self
    {
        $connection = $this->setup->getConnection();
        $table = $this->setup->getTable('samjuk_security_events');

        foreach ($connection->fetchCol($connection->select()->distinct()->from($table, ['module'])) as $module) {
            $normalised = SecurityEventService::normaliseModule((string) $module);
            if ($normalised !== $module) {
                $connection->update($table, ['module' => $normalised], ['module = ?' => $module]);
            }
        }

        $prevHash = null;
        $afterId = 0;
        do {
            $rows = $connection->fetchAll(
                $connection->select()
                    ->from($table, array_merge(['event_id'], EventHasher::FIELDS))
                    ->where('event_id > ?', $afterId)
                    ->order('event_id ASC')
                    ->limit(self::BATCH)
            );
            foreach ($rows as $row) {
                $hash = EventHasher::hash($prevHash, $row);
                $connection->update(
                    $table,
                    ['prev_hash' => $prevHash, 'event_hash' => $hash],
                    ['event_id = ?' => (int) $row['event_id']]
                );
                $prevHash = $hash;
                $afterId = (int) $row['event_id'];
            }
        } while (count($rows) === self::BATCH);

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
