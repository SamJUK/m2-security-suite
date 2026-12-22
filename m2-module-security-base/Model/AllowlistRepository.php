<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model;

use Magento\Framework\Exception\CouldNotSaveException;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Exception\NoSuchEntityException;
use SamJUK\SecurityBase\Model\ResourceModel\AllowlistEntry as AllowlistEntryResource;
use SamJUK\SecurityBase\Model\ResourceModel\AllowlistEntry\CollectionFactory;

class AllowlistRepository
{
    public function __construct(
        private readonly AllowlistEntryResource $resource,
        private readonly AllowlistEntryFactory $entryFactory,
        private readonly CollectionFactory $collectionFactory
    ) {
    }

    public function save(AllowlistEntry $entry): AllowlistEntry
    {
        $value = IpAddress::canonicaliseCidr($entry->getValue());
        if ($value === null) {
            throw new LocalizedException(__('"%1" is not a valid IP address or CIDR.', $entry->getValue()));
        }
        $entry->setValue($value);
        $entry->setData('type', AllowlistEntry::TYPE_IP);

        try {
            $this->resource->save($entry);
        } catch (\Exception $e) {
            throw new CouldNotSaveException(__('Could not save allowlist entry: %1', $e->getMessage()), $e);
        }
        return $entry;
    }

    public function getById(int $id): AllowlistEntry
    {
        $entry = $this->entryFactory->create();
        $this->resource->load($entry, $id);
        if (!$entry->getId()) {
            throw new NoSuchEntityException(__('Allowlist entry with id "%1" does not exist.', $id));
        }
        return $entry;
    }

    public function getByValue(string $value): AllowlistEntry
    {
        $canonical = IpAddress::canonicaliseCidr($value) ?? $value;
        $entry = $this->entryFactory->create();
        $this->resource->load($entry, $canonical, 'value');
        if (!$entry->getId()) {
            throw new NoSuchEntityException(__('Allowlist entry "%1" does not exist.', $value));
        }
        return $entry;
    }

    public function add(string $value, ?string $reason = null): AllowlistEntry
    {
        try {
            $entry = $this->getByValue($value);
        } catch (NoSuchEntityException) {
            $entry = $this->entryFactory->create();
            $entry->setValue($value);
        }
        $entry->setReason(Text::fitNullable($reason, 500));
        $entry->setIsActive(true);
        return $this->save($entry);
    }

    public function delete(AllowlistEntry $entry): void
    {
        $this->resource->delete($entry);
    }

    public function deleteById(int $id): void
    {
        $this->delete($this->getById($id));
    }

    /**
     * @return AllowlistEntry[]
     */
    public function getAll(): array
    {
        return $this->collectionFactory->create()->setOrder('allowlist_id', 'ASC')->getItems();
    }
}
