<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model\ResourceModel;

use Magento\Framework\Model\AbstractModel;
use Magento\Framework\Model\ResourceModel\Db\AbstractDb;
use Magento\Framework\Model\ResourceModel\Db\Context;
use SamJUK\SecurityBase\Service\ListCache;

/**
 * Every write through this resource (repository, admin grid, mass actions, CLI, services)
 * bumps the list cache generation after commit, so lookups never outlive a change.
 */
class BlocklistEntry extends AbstractDb
{
    public const TABLE_NAME = 'samjuk_security_blocklist';
    public const PRIMARY_KEY = 'blocklist_id';

    public function __construct(
        Context $context,
        private readonly ListCache $listCache,
        $connectionName = null
    ) {
        parent::__construct($context, $connectionName);
    }

    protected function _construct(): void
    {
        $this->_init(self::TABLE_NAME, self::PRIMARY_KEY);
    }

    public function deleteExpiredEntries(): int
    {
        $deleted = $this->getConnection()->delete(
            $this->getMainTable(),
            ['expires_at IS NOT NULL', 'expires_at < NOW()']
        );
        if ($deleted > 0) {
            $this->listCache->bump();
        }
        return $deleted;
    }

    public function getByTypeAndValue(string $type, string $value): ?array
    {
        $connection = $this->getConnection();
        $select = $connection->select()
            ->from($this->getMainTable())
            ->where('type = ?', $type)
            ->where('value = ?', $value);

        return $connection->fetchRow($select) ?: null;
    }

    public function isActiveValue(string $type, string $value): bool
    {
        $connection = $this->getConnection();
        $select = $this->activeSelect($type, ['blocklist_id'])->where('value = ?', $value)->limit(1);
        return (bool) $connection->fetchOne($select);
    }

    /**
     * @return string[]
     */
    public function getActiveValues(string $type): array
    {
        return $this->getConnection()->fetchCol($this->activeSelect($type, ['value']));
    }

    /**
     * @return string[]
     */
    public function getActiveCidrs(): array
    {
        return $this->getConnection()->fetchCol(
            $this->activeSelect('IP', ['value'])->where('value LIKE ?', '%/%')
        );
    }

    public function countActive(): int
    {
        return (int) $this->getConnection()->fetchOne($this->activeSelect(null, ['COUNT(*)']));
    }

    private function activeSelect(?string $type, array $columns): \Magento\Framework\DB\Select
    {
        $select = $this->getConnection()->select()
            ->from($this->getMainTable(), $columns)
            ->where('is_active = 1')
            ->where('expires_at IS NULL OR expires_at > NOW()');
        if ($type !== null) {
            $select->where('type = ?', $type);
        }
        return $select;
    }

    protected function _afterSave(AbstractModel $object)
    {
        $this->addCommitCallback([$this->listCache, 'bump']);
        return parent::_afterSave($object);
    }

    protected function _afterDelete(AbstractModel $object)
    {
        $this->addCommitCallback([$this->listCache, 'bump']);
        return parent::_afterDelete($object);
    }
}
