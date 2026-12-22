<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Service;

use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\SecurityEventService;

class EventLogger
{
    public const MODULE = 'account';

    public function __construct(
        private readonly SecurityEventService $events
    ) {
    }

    public function log(
        string $severity,
        string $eventType,
        string $message,
        ?string $entityType = null,
        ?string $entityId = null,
        array $data = []
    ): void {
        if (!Severity::isValid($severity)) {
            throw new \InvalidArgumentException('Unknown severity ' . $severity);
        }
        if (strlen($message) > 500) {
            $message = mb_strcut($message, 0, 497) . '...';
        }
        if ($entityId !== null && strlen($entityId) > 100) {
            $entityId = mb_strcut($entityId, 0, 100);
        }

        $this->events->createEvent(
            eventType: $eventType,
            severity: $severity,
            module: self::MODULE,
            message: $message,
            entityType: $entityType,
            entityId: $entityId,
            eventData: $data
        );
    }
}
