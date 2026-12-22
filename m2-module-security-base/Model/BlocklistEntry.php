<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model;

use Magento\Framework\Model\AbstractModel;
use SamJUK\SecurityBase\Api\Data\BlocklistEntryInterface;
use SamJUK\SecurityBase\Model\ResourceModel\BlocklistEntry as BlocklistEntryResource;

/**
 * Blocklist Entry Model
 */
class BlocklistEntry extends AbstractModel implements BlocklistEntryInterface
{
    /**
     * @inheritdoc
     */
    protected function _construct(): void
    {
        $this->_init(BlocklistEntryResource::class);
    }

    /**
     * @inheritdoc
     */
    public function getBlocklistId(): ?int
    {
        $id = $this->getData(self::BLOCKLIST_ID);
        return $id !== null ? (int) $id : null;
    }

    /**
     * @inheritdoc
     */
    public function setBlocklistId(int $blocklistId): BlocklistEntryInterface
    {
        return $this->setData(self::BLOCKLIST_ID, $blocklistId);
    }

    /**
     * @inheritdoc
     */
    public function getType(): string
    {
        return (string) $this->getData(self::TYPE);
    }

    /**
     * @inheritdoc
     */
    public function setType(string $type): BlocklistEntryInterface
    {
        return $this->setData(self::TYPE, $type);
    }

    /**
     * @inheritdoc
     */
    public function getValue(): string
    {
        return (string) $this->getData(self::VALUE);
    }

    /**
     * @inheritdoc
     */
    public function setValue(string $value): BlocklistEntryInterface
    {
        return $this->setData(self::VALUE, $value);
    }

    /**
     * @inheritdoc
     */
    public function getReason(): ?string
    {
        return $this->getData(self::REASON);
    }

    /**
     * @inheritdoc
     */
    public function setReason(?string $reason): BlocklistEntryInterface
    {
        return $this->setData(self::REASON, $reason);
    }

    /**
     * @inheritdoc
     */
    public function getSourceModule(): ?string
    {
        return $this->getData(self::SOURCE_MODULE);
    }

    /**
     * @inheritdoc
     */
    public function setSourceModule(?string $sourceModule): BlocklistEntryInterface
    {
        return $this->setData(self::SOURCE_MODULE, $sourceModule);
    }

    /**
     * @inheritdoc
     */
    public function isActive(): bool
    {
        return (bool) $this->getData(self::IS_ACTIVE);
    }

    /**
     * @inheritdoc
     */
    public function setIsActive(bool $isActive): BlocklistEntryInterface
    {
        return $this->setData(self::IS_ACTIVE, $isActive);
    }

    /**
     * @inheritdoc
     */
    public function getCreatedAt(): ?string
    {
        return $this->getData(self::CREATED_AT);
    }

    /**
     * @inheritdoc
     */
    public function setCreatedAt(string $createdAt): BlocklistEntryInterface
    {
        return $this->setData(self::CREATED_AT, $createdAt);
    }

    /**
     * @inheritdoc
     */
    public function getUpdatedAt(): ?string
    {
        return $this->getData(self::UPDATED_AT);
    }

    /**
     * @inheritdoc
     */
    public function setUpdatedAt(string $updatedAt): BlocklistEntryInterface
    {
        return $this->setData(self::UPDATED_AT, $updatedAt);
    }

    /**
     * @inheritdoc
     */
    public function getExpiresAt(): ?string
    {
        return $this->getData(self::EXPIRES_AT);
    }

    /**
     * @inheritdoc
     */
    public function setExpiresAt(?string $expiresAt): BlocklistEntryInterface
    {
        return $this->setData(self::EXPIRES_AT, $expiresAt);
    }
}
