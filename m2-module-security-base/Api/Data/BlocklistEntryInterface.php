<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Api\Data;

/**
 * Blocklist Entry Interface
 */
interface BlocklistEntryInterface
{
    public const BLOCKLIST_ID = 'blocklist_id';
    public const TYPE = 'type';
    public const VALUE = 'value';
    public const REASON = 'reason';
    public const SOURCE_MODULE = 'source_module';
    public const IS_ACTIVE = 'is_active';
    public const CREATED_AT = 'created_at';
    public const UPDATED_AT = 'updated_at';
    public const EXPIRES_AT = 'expires_at';

    // Block types
    public const TYPE_IP = 'IP';
    public const TYPE_USER_AGENT = 'USER_AGENT';
    public const TYPE_EMAIL_DOMAIN = 'EMAIL_DOMAIN';
    public const TYPE_ADDRESS_HASH = 'ADDRESS_HASH';

    public function getBlocklistId(): ?int;

    public function setBlocklistId(int $blocklistId): self;

    public function getType(): string;

    public function setType(string $type): self;

    public function getValue(): string;

    public function setValue(string $value): self;

    public function getReason(): ?string;

    public function setReason(?string $reason): self;

    public function getSourceModule(): ?string;

    public function setSourceModule(?string $sourceModule): self;

    public function isActive(): bool;

    public function setIsActive(bool $isActive): self;

    public function getCreatedAt(): ?string;

    public function setCreatedAt(string $createdAt): self;

    public function getUpdatedAt(): ?string;

    public function setUpdatedAt(string $updatedAt): self;

    public function getExpiresAt(): ?string;

    public function setExpiresAt(?string $expiresAt): self;
}
