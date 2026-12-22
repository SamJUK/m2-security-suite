<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model;

use Magento\Framework\Model\AbstractModel;
use SamJUK\SecurityBase\Api\Data\SecurityEventInterface;
use SamJUK\SecurityBase\Model\ResourceModel\SecurityEvent as SecurityEventResource;

/**
 * Security Event Model
 */
class SecurityEvent extends AbstractModel implements SecurityEventInterface
{
    public function __construct(
        private readonly \Magento\Store\Model\StoreManagerInterface $storeManager,
        \Magento\Framework\Model\Context $context,
        \Magento\Framework\Registry $registry,
        ?\Magento\Framework\Model\ResourceModel\AbstractResource $resource = null,
        ?\Magento\Framework\Data\Collection\AbstractDb $resourceCollection = null,
        array $data = []
    ) {
        parent::__construct($context, $registry, $resource, $resourceCollection, $data);
    }


    /**
     * @inheritdoc
     */
    protected function _construct(): void
    {
        $this->_init(SecurityEventResource::class);
    }

    /**
     * @inheritdoc
     */
    public function getEventId(): ?int
    {
        $id = $this->getData(self::EVENT_ID);
        return $id !== null ? (int) $id : null;
    }

    /**
     * @inheritdoc
     */
    public function setEventId(int $eventId): SecurityEventInterface
    {
        return $this->setData(self::EVENT_ID, $eventId);
    }

    /**
     * @inheritdoc
     */
    public function getEventType(): string
    {
        return (string) $this->getData(self::EVENT_TYPE);
    }

    /**
     * @inheritdoc
     */
    public function setEventType(string $eventType): SecurityEventInterface
    {
        return $this->setData(self::EVENT_TYPE, $eventType);
    }

    /**
     * @inheritdoc
     */
    public function getSeverity(): string
    {
        return (string) $this->getData(self::SEVERITY);
    }

    /**
     * @inheritdoc
     */
    public function setSeverity(string $severity): SecurityEventInterface
    {
        return $this->setData(self::SEVERITY, $severity);
    }

    /**
     * @inheritdoc
     */
    public function getModule(): string
    {
        return (string) $this->getData(self::MODULE);
    }

    /**
     * @inheritdoc
     */
    public function setModule(string $module): SecurityEventInterface
    {
        return $this->setData(self::MODULE, $module);
    }

    /**
     * @inheritdoc
     */
    public function getEntityType(): ?string
    {
        return $this->getData(self::ENTITY_TYPE);
    }

    /**
     * @inheritdoc
     */
    public function setEntityType(?string $entityType): SecurityEventInterface
    {
        return $this->setData(self::ENTITY_TYPE, $entityType);
    }

    /**
     * @inheritdoc
     */
    public function getEntityId(): ?string
    {
        $entityId = $this->getData(self::ENTITY_ID);
        return $entityId === null ? null : (string) $entityId;
    }

    /**
     * @inheritdoc
     */
    public function setEntityId($entityId): SecurityEventInterface
    {
        return $this->setData(self::ENTITY_ID, $entityId);
    }

    /**
     * @inheritdoc
     */
    public function getIpAddress(): ?string
    {
        return $this->getData(self::IP_ADDRESS);
    }

    /**
     * @inheritdoc
     */
    public function setIpAddress(?string $ipAddress): SecurityEventInterface
    {
        return $this->setData(self::IP_ADDRESS, $ipAddress);
    }

    /**
     * @inheritdoc
     */
    public function getUserAgent(): ?string
    {
        return $this->getData(self::USER_AGENT);
    }

    /**
     * @inheritdoc
     */
    public function setUserAgent(?string $userAgent): SecurityEventInterface
    {
        return $this->setData(self::USER_AGENT, $userAgent);
    }

    /**
     * @inheritdoc
     */
    public function getEventData(): ?array
    {
        $data = $this->getData(self::EVENT_DATA);
        if (is_string($data)) {
            $decoded = json_decode($data, true);
            return is_array($decoded) ? $decoded : null;
        }
        return is_array($data) ? $data : null;
    }

    /**
     * @inheritdoc
     */
    public function setEventData(?array $eventData): SecurityEventInterface
    {
        if (is_array($eventData)) {
            $eventData = json_encode($eventData);
        }
        return $this->setData(self::EVENT_DATA, $eventData);
    }

    /**
     * @inheritdoc
     */
    public function getMessage(): ?string
    {
        return $this->getData(self::MESSAGE);
    }

    /**
     * @inheritdoc
     */
    public function setMessage(?string $message): SecurityEventInterface
    {
        return $this->setData(self::MESSAGE, $message);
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
    public function setCreatedAt(string $createdAt): SecurityEventInterface
    {
        return $this->setData(self::CREATED_AT, $createdAt);
    }

    public function getStoreUrl(): ?string
    {
        return $this->storeManager->getStore()?->getBaseUrl(\Magento\Framework\UrlInterface::URL_TYPE_WEB) ?? 'Unknown';
    }

    public function getPrevHash(): ?string
    {
        return $this->getData(self::PREV_HASH);
    }

    public function getEventHash(): ?string
    {
        return $this->getData(self::EVENT_HASH);
    }
}
