<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model\ResourceModel\BlocklistEntry;

use Magento\Framework\Model\ResourceModel\Db\Collection\AbstractCollection;
use SamJUK\SecurityBase\Model\BlocklistEntry;
use SamJUK\SecurityBase\Model\ResourceModel\BlocklistEntry as BlocklistEntryResource;

/**
 * Blocklist Entry Collection
 */
class Collection extends AbstractCollection
{
    /**
     * @var string
     */
    protected $_idFieldName = 'blocklist_id';

    /**
     * @inheritdoc
     */
    protected function _construct(): void
    {
        $this->_init(BlocklistEntry::class, BlocklistEntryResource::class);
    }

    /**
     * Filter by type
     *
     * @param string $type
     * @return $this
     */
    public function addTypeFilter(string $type): self
    {
        $this->addFieldToFilter('type', $type);
        return $this;
    }

    /**
     * Filter active entries only
     *
     * @return $this
     */
    public function addActiveFilter(): self
    {
        $this->addFieldToFilter('is_active', 1);
        $this->getSelect()->where('expires_at IS NULL OR expires_at > NOW()');
        return $this;
    }
}
