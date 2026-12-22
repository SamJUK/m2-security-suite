<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Alert;

use SamJUK\SecurityBase\Model\Config;

/**
 * Signed JSON webhook. With a secret configured, X-Security-Signature is
 * hex(HMAC-SHA256(secret, X-Security-Timestamp . "." . raw body)).
 */
class WebhookAlertHandler implements ChannelInterface
{
    public function __construct(
        private readonly Config $config,
        private readonly HttpPoster $httpPoster
    ) {
    }

    public function getCode(): string
    {
        return 'webhook';
    }

    public function isEnabled(): bool
    {
        return $this->config->isWebhookEnabled();
    }

    public function isConfigured(): bool
    {
        return (bool) $this->config->getWebhookUrl();
    }

    public function getSeverityThreshold(): string
    {
        return $this->config->getWebhookSeverityThreshold();
    }

    public function supportsSyncDelivery(): bool
    {
        return true;
    }

    public function buildPayload(array $event): array
    {
        return [
            'type' => 'security_event',
            'timestamp' => gmdate('c', strtotime((string) $event['created_at'] . ' UTC') ?: time()),
            'event_id' => $event['event_id'],
            'event_type' => $event['event_type'],
            'severity' => $event['severity'],
            'module' => $event['module'],
            'message' => $event['message'],
            'entity' => ['type' => $event['entity_type'], 'id' => $event['entity_id']],
            'context' => ['ip_address' => $event['ip_address'], 'user_agent' => $event['user_agent']],
            'data' => $event['event_data'],
            'event_hash' => $event['event_hash'] ?? null,
        ];
    }

    public function send(array $payload): void
    {
        $url = $this->config->getWebhookUrl();
        if (!$url) {
            throw new \RuntimeException('Webhook URL is not configured');
        }

        $body = (string) json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $headers = [
            'X-Security-Event' => (string) ($payload['event_type'] ?? $payload['type'] ?? 'unknown'),
        ];
        if (isset($payload['severity'])) {
            $headers['X-Security-Severity'] = (string) $payload['severity'];
        }

        $this->httpPoster->post($url, $body, $headers + $this->signatureHeaders($body, time()));
    }

    /**
     * @return array<string, string>
     */
    public function signatureHeaders(string $body, int $timestamp): array
    {
        $secret = $this->config->getWebhookSecret();
        if (!$secret) {
            return [];
        }

        return [
            'X-Security-Timestamp' => (string) $timestamp,
            'X-Security-Signature' => self::sign($secret, $timestamp, $body),
        ];
    }

    public static function sign(string $secret, int $timestamp, string $body): string
    {
        return hash_hmac('sha256', $timestamp . '.' . $body, $secret);
    }
}
