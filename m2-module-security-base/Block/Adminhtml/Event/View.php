<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Block\Adminhtml\Event;

use Magento\Backend\Block\Template;
use Magento\Framework\DataObject;
use SamJUK\SecurityBase\Api\Data\SecurityEventInterface;

class View extends Template
{
    private ?SecurityEventInterface $event = null;

    public function setEvent(SecurityEventInterface $event): self
    {
        $this->event = $event;
        return $this;
    }

    public function getEvent(): ?SecurityEventInterface
    {
        return $this->event;
    }

    public function getFormattedEventData(): string
    {
        $data = $this->event?->getEventData();
        if ($data !== null) {
            return (string) json_encode(
                $data,
                JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE
            );
        }

        return $this->event instanceof DataObject ? (string) $this->event->getData('event_data') : '';
    }

    public function getBackUrl(): string
    {
        return $this->getUrl('*/*/index');
    }
}
