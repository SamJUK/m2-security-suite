<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\SelfWatch;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\FlagManager;
use Magento\Framework\UrlInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Service\Alert\HttpPoster;
use SamJUK\SecurityBase\Service\Alert\WebhookAlertHandler;

/**
 * Proves the suite and its cron are alive. The run time is always recorded (the admin
 * staleness check reads it); the POST only goes out when a webhook URL is configured.
 */
class Heartbeat
{
    public const FLAG = 'samjuk_security_heartbeat';
    public const STALE_AFTER = 7200;
    private const WINDOW = 900;

    public function __construct(
        private readonly Config $config,
        private readonly FlagManager $flagManager,
        private readonly ResourceConnection $resource,
        private readonly HttpPoster $httpPoster,
        private readonly WebhookAlertHandler $webhook,
        private readonly UrlInterface $url
    ) {
    }

    public function lastRun(): ?int
    {
        $value = $this->flagManager->getFlagData(self::FLAG);
        return is_numeric($value) ? (int) $value : null;
    }

    public function isStale(?int $now = null): bool
    {
        $last = $this->lastRun();
        return $last === null || ($now ?? time()) - $last > self::STALE_AFTER;
    }

    public function payload(): array
    {
        return [
            'type' => 'heartbeat',
            'timestamp' => gmdate('c'),
            'site' => $this->url->getBaseUrl(),
            'window_seconds' => self::WINDOW,
            'counts' => $this->countsBySeverity(self::WINDOW),
            'enforce_mode' => $this->config->getEnforceMode(),
            'enforce_areas' => $this->config->getEnforcedAreas(),
            'last_cron_run' => ($last = $this->lastRun()) ? gmdate('c', $last) : null,
        ];
    }

    /**
     * @return bool whether a POST was sent
     */
    public function beat(): bool
    {
        $payload = $this->payload();
        $this->flagManager->saveFlag(self::FLAG, time());

        $url = $this->config->getWebhookUrl();
        if (!$this->config->isEnabled() || !$this->config->isHeartbeatEnabled() || !$url) {
            return false;
        }

        $body = (string) json_encode($payload, JSON_UNESCAPED_SLASHES);
        $this->httpPoster->post(
            $url,
            $body,
            ['X-Security-Event' => 'heartbeat'] + $this->webhook->signatureHeaders($body, time())
        );
        return true;
    }

    /**
     * @return array<string, int>
     */
    private function countsBySeverity(int $seconds): array
    {
        $connection = $this->resource->getConnection();
        return array_map('intval', $connection->fetchPairs(
            $connection->select()
                ->from($this->resource->getTableName('samjuk_security_events'), ['severity', 'COUNT(*)'])
                ->where('created_at >= ?', gmdate('Y-m-d H:i:s', time() - $seconds))
                ->group('severity')
        ));
    }
}
