<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Alert;

use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\Severity;

class SlackAlertHandler implements ChannelInterface
{
    private const SEVERITY_EMOJI = [
        Severity::CRITICAL => ':rotating_light:',
        Severity::HIGH => ':warning:',
        Severity::MEDIUM => ':large_orange_diamond:',
        Severity::LOW => ':information_source:',
        Severity::INFO => ':memo:',
    ];

    public function __construct(
        private readonly Config $config,
        private readonly HttpPoster $httpPoster
    ) {
    }

    public function getCode(): string
    {
        return 'slack';
    }

    public function isEnabled(): bool
    {
        return $this->config->isSlackEnabled();
    }

    public function isConfigured(): bool
    {
        return (bool) $this->config->getSlackWebhookUrl();
    }

    public function getSeverityThreshold(): string
    {
        return $this->config->getSlackSeverityThreshold();
    }

    public function supportsSyncDelivery(): bool
    {
        return true;
    }

    /**
     * Every interpolated value is escaped: messages carry attacker input (usernames, paths),
     * and unescaped <url|text> renders as a link in mrkdwn.
     */
    public function buildPayload(array $event): array
    {
        $severity = (string) $event['severity'];
        $entity = $event['entity_type']
            ? sprintf('%s: %s', $event['entity_type'], $event['entity_id'])
            : 'N/A';

        return [
            'attachments' => [[
                'color' => Severity::getColour($severity),
                'title' => sprintf(
                    '%s Security Alert: %s',
                    self::SEVERITY_EMOJI[$severity] ?? ':bell:',
                    self::escape((string) $event['event_type'])
                ),
                'text' => self::escape((string) $event['message']),
                'fields' => [
                    ['title' => 'Severity', 'value' => self::escape($severity), 'short' => true],
                    ['title' => 'Module', 'value' => self::escape((string) $event['module']), 'short' => true],
                    ['title' => 'IP Address', 'value' => self::escape((string) ($event['ip_address'] ?? 'N/A')), 'short' => true],
                    ['title' => 'Entity', 'value' => self::escape($entity), 'short' => true],
                    ['title' => 'Store', 'value' => self::escape((string) ($event['store_url'] ?? 'Unknown')), 'short' => true],
                ],
                'footer' => 'SamJUK Security Suite',
                'ts' => strtotime((string) $event['created_at'] . ' UTC') ?: time(),
            ]],
        ];
    }

    public function send(array $payload): void
    {
        $url = $this->config->getSlackWebhookUrl();
        if (!$url) {
            throw new \RuntimeException('Slack webhook URL is not configured');
        }
        // Convert at delivery so previously queued alerts and retries use the current destination.
        $discord = DiscordMessage::endpoint($url);
        if ($discord !== null) {
            if (!isset($payload['attachments'][0]['fields'], $payload['attachments'][0]['ts'])) {
                throw new \RuntimeException('Missing Discord alert data');
            }
            $url = $discord;
            $payload = DiscordMessage::fromAttachment($payload['attachments'][0], $this->config);
        }
        $this->httpPoster->post(
            $url,
            json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR)
        );
    }

    public static function escape(string $text): string
    {
        return str_replace(['&', '<', '>'], ['&amp;', '&lt;', '&gt;'], $text);
    }
}
