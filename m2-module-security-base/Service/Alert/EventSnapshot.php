<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Alert;

use SamJUK\SecurityBase\Api\Data\SecurityEventInterface;

class EventSnapshot
{
    public static function fromEvent(SecurityEventInterface $event): array
    {
        return [
            'event_id' => $event->getEventId(),
            'event_type' => $event->getEventType(),
            'severity' => $event->getSeverity(),
            'module' => $event->getModule(),
            'message' => (string) $event->getMessage(),
            'entity_type' => $event->getEntityType(),
            'entity_id' => $event->getEntityId(),
            'ip_address' => $event->getIpAddress(),
            'user_agent' => $event->getUserAgent(),
            'event_data' => $event->getEventData(),
            'created_at' => $event->getCreatedAt() ?: gmdate('Y-m-d H:i:s'),
            'store_url' => $event->getStoreUrl(),
            'event_hash' => $event->getEventHash(),
        ];
    }

    public static function synthetic(string $type, string $severity, string $message, array $data = []): array
    {
        return [
            'event_id' => null,
            'event_type' => $type,
            'severity' => $severity,
            'module' => 'base',
            'message' => $message,
            'entity_type' => null,
            'entity_id' => null,
            'ip_address' => null,
            'user_agent' => null,
            'event_data' => $data ?: null,
            'created_at' => gmdate('Y-m-d H:i:s'),
            'store_url' => null,
            'event_hash' => null,
        ];
    }
}
