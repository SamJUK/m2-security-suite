<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Service;

use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Helper\IpHelper;
use SamJUK\SecurityBase\Service\SecurityEventService;

class EventLogger
{
    public const MODULE = 'webapi';

    public function __construct(
        private readonly SecurityEventService $eventService,
        private readonly IpHelper $ipHelper,
        private readonly LoggerInterface $logger
    ) {
    }

    public function high(string $eventType, string $message, array $data = []): void
    {
        $this->log('high', $eventType, $message, $data);
    }

    public function medium(string $eventType, string $message, array $data = []): void
    {
        $this->log('medium', $eventType, $message, $data);
    }

    public function clientIp(): string
    {
        return $this->ipHelper->getClientIp();
    }

    private function log(string $severity, string $eventType, string $message, array $data): void
    {
        try {
            $data += ['ip' => $this->ipHelper->getClientIp()];
            $this->eventService->{$severity}($eventType, self::MODULE, mb_substr($message, 0, 480), 'webapi_request', null, $data);
        } catch (\Throwable $e) {
            $this->logger->warning('[SecurityWebapi] could not record event ' . $eventType . ': ' . $e->getMessage());
        }
    }
}
