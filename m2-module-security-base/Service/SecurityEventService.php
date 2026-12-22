<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service;

use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Api\Data\SecurityEventInterface;
use SamJUK\SecurityBase\Api\SecurityEventRepositoryInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\SecurityEventFactory;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Model\Text;
use Magento\Framework\HTTP\Header as HttpHeader;

/**
 * Service for creating and logging security events
 */
class SecurityEventService
{
    private const LENGTHS = [
        'event_type' => 100,
        'module' => 100,
        'entity_type' => 100,
        'entity_id' => 100,
        'ip_address' => 45,
        'user_agent' => 500,
        'message' => 500,
    ];
    private const MAX_EVENT_DATA_BYTES = 60000;
    private const EVENT_DATA_PREVIEW_BYTES = 4000;

    public function __construct(
        private readonly SecurityEventRepositoryInterface $eventRepository,
        private readonly SecurityEventFactory $eventFactory,
        private readonly AlertService $alertService,
        private readonly Config $config,
        private readonly ClientIp $clientIp,
        private readonly HttpHeader $httpHeader,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * Create and log a security event
     */
    public function createEvent(
        string $eventType,
        string $severity,
        string $module,
        string $message,
        ?string $entityType = null,
        ?string $entityId = null,
        ?array $eventData = null,
        ?string $ipAddress = null,
        ?string $userAgent = null
    ): SecurityEventInterface {
        if (!Severity::isValid($severity)) {
            throw new \InvalidArgumentException(sprintf(
                'Invalid security event severity "%s", expected one of %s',
                $severity,
                implode(', ', Severity::getAll())
            ));
        }

        $eventType = Text::fit($eventType, self::LENGTHS['event_type']);
        $module = Text::fit(self::normaliseModule($module), self::LENGTHS['module']);
        $message = Text::fit($message, self::LENGTHS['message']);

        if (!$this->config->isEnabled()) {
            // Still create the event object but don't persist or alert
            $event = $this->eventFactory->create();
            $event->setEventType($eventType)
                ->setSeverity($severity)
                ->setModule($module)
                ->setMessage($message);
            return $event;
        }

        // Auto-populate IP and User Agent if not provided
        $ipAddress = $ipAddress ?? $this->resolveClientIp();
        $userAgent = $userAgent ?? $this->httpHeader->getHttpUserAgent() ?: null;

        $entityType = Text::fitNullable($entityType, self::LENGTHS['entity_type']);
        $entityId = Text::fitNullable($entityId, self::LENGTHS['entity_id']);
        $ipAddress = Text::fitNullable($ipAddress, self::LENGTHS['ip_address'], '');
        $userAgent = Text::fitNullable($userAgent, self::LENGTHS['user_agent']);
        $eventData = self::fitEventData($eventData);

        $event = $this->eventFactory->create();
        $event->setEventType($eventType)
            ->setSeverity($severity)
            ->setModule($module)
            ->setMessage($message)
            ->setEntityType($entityType)
            ->setEntityId($entityId)
            ->setEventData($eventData)
            ->setIpAddress($ipAddress)
            ->setUserAgent($userAgent);

        try {
            $this->eventRepository->save($event);
            $this->logger->info(
                sprintf(
                    '[SecurityBase] Event logged: [%s] %s - %s',
                    $severity,
                    $eventType,
                    $message
                ),
                [
                    'event_id' => $event->getEventId(),
                    'module' => $module,
                    'ip_address' => $ipAddress,
                ]
            );

            // Trigger alerting based on severity
            $this->alertService->processEvent($event);

        } catch (\Throwable $e) {
            $this->logger->error(
                '[SecurityBase] Failed to save security event: ' . $e->getMessage(),
                [
                    'event_type' => $eventType,
                    'severity' => $severity,
                    'module' => $module,
                ]
            );
        }

        return $event;
    }

    /**
     * Package short name: "SecurityCarding", "SamJUK_SecurityCustomerAccount" and
     * "security-hardening" become "carding", "customeraccount" and "hardening".
     */
    public static function normaliseModule(string $module): string
    {
        $module = strtolower(trim($module));
        $module = (string) preg_replace('/^samjuk[_\-]?/', '', $module);
        $module = (string) preg_replace('/^security[_\-]?/', '', $module);
        return $module !== '' ? $module : 'base';
    }

    /**
     * event_data is a TEXT column (64 KB). Oversized payloads keep a preview rather than failing the insert.
     */
    private static function fitEventData(?array $eventData): ?array
    {
        if ($eventData === null) {
            return null;
        }
        $json = (string) json_encode($eventData);
        if (strlen($json) <= self::MAX_EVENT_DATA_BYTES) {
            return $eventData;
        }
        return [
            'truncated' => true,
            'bytes' => strlen($json),
            'preview' => mb_strcut($json, 0, self::EVENT_DATA_PREVIEW_BYTES),
        ];
    }

    private function resolveClientIp(): ?string
    {
        $ip = $this->clientIp->get();
        return $ip === ClientIp::UNKNOWN ? null : $ip;
    }

    /**
     * Create a CRITICAL severity event
     */
    public function critical(
        string $eventType,
        string $module,
        string $message,
        ?string $entityType = null,
        ?string $entityId = null,
        ?array $eventData = null
    ): SecurityEventInterface {
        return $this->createEvent(
            $eventType,
            Severity::CRITICAL,
            $module,
            $message,
            $entityType,
            $entityId,
            $eventData
        );
    }

    /**
     * Create a HIGH severity event
     */
    public function high(
        string $eventType,
        string $module,
        string $message,
        ?string $entityType = null,
        ?string $entityId = null,
        ?array $eventData = null
    ): SecurityEventInterface {
        return $this->createEvent(
            $eventType,
            Severity::HIGH,
            $module,
            $message,
            $entityType,
            $entityId,
            $eventData
        );
    }

    /**
     * Create a MEDIUM severity event
     */
    public function medium(
        string $eventType,
        string $module,
        string $message,
        ?string $entityType = null,
        ?string $entityId = null,
        ?array $eventData = null
    ): SecurityEventInterface {
        return $this->createEvent(
            $eventType,
            Severity::MEDIUM,
            $module,
            $message,
            $entityType,
            $entityId,
            $eventData
        );
    }

    /**
     * Create a LOW severity event
     */
    public function low(
        string $eventType,
        string $module,
        string $message,
        ?string $entityType = null,
        ?string $entityId = null,
        ?array $eventData = null
    ): SecurityEventInterface {
        return $this->createEvent(
            $eventType,
            Severity::LOW,
            $module,
            $message,
            $entityType,
            $entityId,
            $eventData
        );
    }

    /**
     * Create an INFO severity event
     */
    public function info(
        string $eventType,
        string $module,
        string $message,
        ?string $entityType = null,
        ?string $entityId = null,
        ?array $eventData = null
    ): SecurityEventInterface {
        return $this->createEvent(
            $eventType,
            Severity::INFO,
            $module,
            $message,
            $entityType,
            $entityId,
            $eventData
        );
    }
}
