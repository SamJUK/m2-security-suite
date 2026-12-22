<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Alert;

use Magento\Framework\App\Area;
use Magento\Framework\Mail\Template\TransportBuilder;
use Magento\Framework\Translate\Inline\StateInterface;
use Magento\Store\Model\Store;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\Severity;

class EmailAlertHandler implements ChannelInterface
{
    public function __construct(
        private readonly Config $config,
        private readonly TransportBuilder $transportBuilder,
        private readonly StateInterface $inlineTranslation
    ) {
    }

    public function getCode(): string
    {
        return 'email';
    }

    public function isEnabled(): bool
    {
        return $this->config->isEmailEnabled();
    }

    public function isConfigured(): bool
    {
        return (bool) $this->config->getEmailRecipient();
    }

    public function getSeverityThreshold(): string
    {
        return $this->config->getEmailSeverityThreshold();
    }

    public function supportsSyncDelivery(): bool
    {
        return false;
    }

    public function buildPayload(array $event): array
    {
        return [
            'event_type' => (string) $event['event_type'],
            'severity' => (string) $event['severity'],
            'severity_hex' => Severity::getColour((string) $event['severity']),
            'module' => (string) $event['module'],
            'message' => (string) $event['message'],
            'entity_type' => (string) ($event['entity_type'] ?? ''),
            'entity_id' => (string) ($event['entity_id'] ?? ''),
            'ip_address' => (string) ($event['ip_address'] ?? 'Unknown'),
            'user_agent' => (string) ($event['user_agent'] ?? 'Unknown'),
            'created_at' => (string) $event['created_at'],
            'store_url' => (string) ($event['store_url'] ?? 'Unknown'),
        ];
    }

    public function send(array $payload): void
    {
        $recipient = $this->config->getEmailRecipient();
        if (!$recipient) {
            throw new \RuntimeException('Email recipient is not configured');
        }

        $this->inlineTranslation->suspend();
        try {
            $this->transportBuilder
                ->setTemplateIdentifier($this->config->getEmailTemplate())
                ->setTemplateOptions(['area' => Area::AREA_ADMINHTML, 'store' => Store::DEFAULT_STORE_ID])
                ->setTemplateVars($payload)
                ->setFromByScope($this->config->getEmailSender())
                ->addTo($recipient)
                ->getTransport()
                ->sendMessage();
        } finally {
            $this->inlineTranslation->resume();
        }
    }
}
