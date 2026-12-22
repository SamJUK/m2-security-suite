<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model;

use Magento\Framework\Model\AbstractModel;
use SamJUK\SecurityBase\Model\ResourceModel\AllowlistEntry as AllowlistEntryResource;

class AllowlistEntry extends AbstractModel
{
    public const TYPE_IP = 'IP';

    protected $_eventPrefix = 'samjuk_security_allowlist';

    protected function _construct(): void
    {
        $this->_init(AllowlistEntryResource::class);
    }

    public function getValue(): string
    {
        return (string) $this->getData('value');
    }

    public function setValue(string $value): self
    {
        return $this->setData('value', $value);
    }

    public function getReason(): ?string
    {
        return $this->getData('reason');
    }

    public function setReason(?string $reason): self
    {
        return $this->setData('reason', $reason);
    }

    public function isActive(): bool
    {
        return (bool) $this->getData('is_active');
    }

    public function setIsActive(bool $active): self
    {
        return $this->setData('is_active', $active ? 1 : 0);
    }
}
