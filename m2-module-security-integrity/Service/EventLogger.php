<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

use SamJUK\SecurityBase\Service\SecurityEventService;

/**
 * Paths can outgrow the event columns (entity_id 100, message 500); an oversized value
 * would make the insert fail and the event would be lost.
 */
class EventLogger
{
    public const MODULE = 'integrity';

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
        if ($entityId !== null && strlen($entityId) > 100) {
            $entityId = '...' . substr($entityId, -97);
        }
        if (strlen($message) > 500) {
            $message = mb_strcut($message, 0, 497) . '...';
        }
        $this->events->createEvent($eventType, $severity, self::MODULE, $message, $entityType, $entityId, $data);
    }

    public static function cliUser(): string
    {
        $user = function_exists('posix_geteuid') ? (posix_getpwuid(posix_geteuid())['name'] ?? null) : null;
        return 'cli:' . ($user ?: (get_current_user() ?: 'unknown'));
    }
}
