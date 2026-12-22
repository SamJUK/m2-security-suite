<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Api\Data;

/**
 * Security Event Interface
 */
interface SecurityEventInterface
{
    public const EVENT_ID = 'event_id';
    public const EVENT_TYPE = 'event_type';
    public const SEVERITY = 'severity';
    public const MODULE = 'module';
    public const ENTITY_TYPE = 'entity_type';
    public const ENTITY_ID = 'entity_id';
    public const IP_ADDRESS = 'ip_address';
    public const USER_AGENT = 'user_agent';
    public const EVENT_DATA = 'event_data';
    public const MESSAGE = 'message';
    public const CREATED_AT = 'created_at';
    public const PREV_HASH = 'prev_hash';
    public const EVENT_HASH = 'event_hash';

    public function getEventId(): ?int;

    public function setEventId(int $eventId): self;

    public function getEventType(): string;

    public function setEventType(string $eventType): self;

    public function getSeverity(): string;

    public function setSeverity(string $severity): self;

    public function getModule(): string;

    public function setModule(string $module): self;

    public function getEntityType(): ?string;

    public function setEntityType(?string $entityType): self;

    public function getEntityId(): ?string;

    public function setEntityId($entityId): self;

    public function getIpAddress(): ?string;

    public function setIpAddress(?string $ipAddress): self;

    public function getUserAgent(): ?string;

    public function setUserAgent(?string $userAgent): self;

    public function getEventData(): ?array;

    public function setEventData(?array $eventData): self;

    public function getMessage(): ?string;

    public function setMessage(?string $message): self;

    public function getCreatedAt(): ?string;

    public function setCreatedAt(string $createdAt): self;

    public function getStoreUrl(): ?string;

    public function getPrevHash(): ?string;

    public function getEventHash(): ?string;
}
