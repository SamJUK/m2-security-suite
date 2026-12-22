<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model\ResourceModel;

use Magento\Framework\Model\AbstractModel;
use Magento\Framework\Model\ResourceModel\Db\AbstractDb;
use Magento\Framework\Model\ResourceModel\Db\Context;
use SamJUK\SecurityBase\Service\ListCache;

class AllowlistEntry extends AbstractDb
{
    public const TABLE_NAME = 'samjuk_security_allowlist';

    public function __construct(
        Context $context,
        private readonly ListCache $listCache,
        $connectionName = null
    ) {
        parent::__construct($context, $connectionName);
    }

    protected function _construct(): void
    {
        $this->_init(self::TABLE_NAME, 'allowlist_id');
    }

    /**
     * @return string[]
     */
    public function getActiveValues(): array
    {
        $connection = $this->getConnection();
        return $connection->fetchCol(
            $connection->select()->from($this->getMainTable(), ['value'])->where('is_active = 1')
        );
    }

    public function countActive(): int
    {
        return count($this->getActiveValues());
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
