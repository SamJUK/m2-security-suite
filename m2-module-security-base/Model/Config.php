<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\Encryption\EncryptorInterface;
use SamJUK\SecurityBase\Api\JitteredConfigInterface;
use SamJUK\SecurityBase\Service\InstallJitter;

class Config implements JitteredConfigInterface
{
    public const XML_PATH_ENABLED = 'samjuk_security/general/enabled';
    public const XML_PATH_INSTALL_SECRET = 'samjuk_security/general/install_secret';

    public const XML_PATH_TRUSTED_PROXIES = 'samjuk_security/network/trusted_proxies';
    public const XML_PATH_FORWARDED_HEADER = 'samjuk_security/network/forwarded_header';

    public const XML_PATH_ADMIN_IPS = 'samjuk_security/allowlist/admin_ips';
    public const XML_PATH_VERIFY_SEARCH_ENGINES = 'samjuk_security/allowlist/verify_search_engines';

    public const XML_PATH_ENFORCE_MODE = 'samjuk_security/blocklist/enforce_mode';
    public const XML_PATH_ENFORCE_AREA_PREFIX = 'samjuk_security/blocklist/enforce_';
    public const XML_PATH_IPV6_BLOCK_PREFIX = 'samjuk_security/blocklist/ipv6_block_prefix';
    public const XML_PATH_BLOCKLIST_LOG_THROTTLE = 'samjuk_security/blocklist/log_throttle';

    public const ENFORCE_OFF = 'off';
    public const ENFORCE_LOG = 'log';
    public const ENFORCE_BLOCK = 'block';
    public const ENFORCE_AREAS = ['frontend', 'adminhtml', 'webapi_rest', 'webapi_soap', 'graphql'];

    // Alerting configuration
    public const XML_PATH_EMAIL_ENABLED = 'samjuk_security/alerting/email_enabled';
    public const XML_PATH_EMAIL_RECIPIENT = 'samjuk_security/alerting/email_recipient';
    public const XML_PATH_EMAIL_SENDER = 'samjuk_security/alerting/email_sender';
    public const XML_PATH_EMAIL_TEMPLATE = 'samjuk_security/alerting/email_template';
    public const XML_PATH_EMAIL_SEVERITY_THRESHOLD = 'samjuk_security/alerting/email_severity_threshold';

    public const XML_PATH_SLACK_ENABLED = 'samjuk_security/alerting/slack_enabled';
    public const XML_PATH_SLACK_WEBHOOK_URL = 'samjuk_security/alerting/slack_webhook_url';
    public const XML_PATH_SLACK_SEVERITY_THRESHOLD = 'samjuk_security/alerting/slack_severity_threshold';

    public const XML_PATH_WEBHOOK_ENABLED = 'samjuk_security/alerting/webhook_enabled';
    public const XML_PATH_WEBHOOK_URL = 'samjuk_security/alerting/webhook_url';
    public const XML_PATH_WEBHOOK_SECRET = 'samjuk_security/alerting/webhook_secret';
    public const XML_PATH_WEBHOOK_SEVERITY_THRESHOLD = 'samjuk_security/alerting/webhook_severity_threshold';

    public const XML_PATH_CRITICAL_SYNC = 'samjuk_security/alerting/critical_sync';
    public const XML_PATH_ALERT_CAP = 'samjuk_security/alerting/cap_per_window';
    public const XML_PATH_ALERT_CAP_WINDOW = 'samjuk_security/alerting/cap_window';
    public const XML_PATH_JSONL_ENABLED = 'samjuk_security/alerting/jsonl_enabled';
    public const XML_PATH_JSONL_FILE = 'samjuk_security/alerting/jsonl_file';
    public const DEFAULT_JSONL_FILE = 'security-events.jsonl';

    public const XML_PATH_HEARTBEAT_ENABLED = 'samjuk_security/heartbeat/enabled';

    // Retention configuration
    public const XML_PATH_RETENTION_CRITICAL = 'samjuk_security/retention/critical_days';
    public const XML_PATH_RETENTION_HIGH = 'samjuk_security/retention/high_days';
    public const XML_PATH_RETENTION_MEDIUM = 'samjuk_security/retention/medium_days';
    public const XML_PATH_RETENTION_LOW = 'samjuk_security/retention/low_days';
    public const XML_PATH_RETENTION_INFO = 'samjuk_security/retention/info_days';

    // Default retention values
    private const DEFAULT_RETENTION = [
        Severity::CRITICAL => 365,
        Severity::HIGH => 180,
        Severity::MEDIUM => 90,
        Severity::LOW => 30,
        Severity::INFO => 7,
    ];

    private const JITTERED = [
        self::XML_PATH_ALERT_CAP => 50,
        self::XML_PATH_ALERT_CAP_WINDOW => 300,
        self::XML_PATH_BLOCKLIST_LOG_THROTTLE => 600,
    ];

    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly EncryptorInterface $encryptor,
        private readonly DeploymentConfig $deploymentConfig,
        private readonly InstallJitter $jitter
    ) {
    }

    public function getJitteredDefaults(): array
    {
        return self::JITTERED;
    }

    /**
     * Per-install HMAC key for suite modules. Falls back to a key derived from the env.php
     * crypt key if the install patch has not run or the value was cleared.
     */
    public function getInstallSecret(): string
    {
        $stored = (string) $this->scopeConfig->getValue(self::XML_PATH_INSTALL_SECRET);
        $secret = $stored !== '' ? (string) $this->encryptor->decrypt($stored) : '';
        if ($secret !== '') {
            return $secret;
        }

        return hash_hmac(
            'sha256',
            'samjuk_security/install_secret',
            (string) $this->deploymentConfig->get('crypt/key')
        );
    }

    /**
     * Check if module is enabled
     */
    public function isEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_ENABLED);
    }

    /**
     * @return string[] canonical IPs and CIDRs
     */
    public function getTrustedProxies(): array
    {
        return IpAddress::parseList($this->scopeConfig->getValue(self::XML_PATH_TRUSTED_PROXIES));
    }

    public function getForwardedHeader(): string
    {
        return (string) ($this->scopeConfig->getValue(self::XML_PATH_FORWARDED_HEADER) ?: 'none');
    }

    /**
     * @return string[] canonical IPs and CIDRs
     */
    public function getAdminIps(): array
    {
        return IpAddress::parseList($this->scopeConfig->getValue(self::XML_PATH_ADMIN_IPS));
    }

    public function isSearchEngineVerificationEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_VERIFY_SEARCH_ENGINES);
    }

    public function getEnforceMode(): string
    {
        $mode = (string) $this->scopeConfig->getValue(self::XML_PATH_ENFORCE_MODE);
        return in_array($mode, [self::ENFORCE_OFF, self::ENFORCE_LOG, self::ENFORCE_BLOCK], true)
            ? $mode
            : self::ENFORCE_LOG;
    }

    public function isEnforcedInArea(string $area): bool
    {
        return in_array($area, self::ENFORCE_AREAS, true)
            && $this->scopeConfig->isSetFlag(self::XML_PATH_ENFORCE_AREA_PREFIX . $area);
    }

    /**
     * @return string[]
     */
    public function getEnforcedAreas(): array
    {
        return array_values(array_filter(self::ENFORCE_AREAS, fn (string $area) => $this->isEnforcedInArea($area)));
    }

    public function isBlocklistEnforcementEnabled(): bool
    {
        return $this->getEnforceMode() === self::ENFORCE_BLOCK;
    }

    public function getIpv6BlockPrefix(): int
    {
        $value = $this->scopeConfig->getValue(self::XML_PATH_IPV6_BLOCK_PREFIX);
        return $value === null || $value === '' ? 64 : max(0, min(128, (int) $value));
    }

    /**
     * Check if email alerting is enabled
     */
    public function isEmailEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_EMAIL_ENABLED);
    }

    /**
     * Get email recipient
     */
    public function getEmailRecipient(): ?string
    {
        return $this->scopeConfig->getValue(self::XML_PATH_EMAIL_RECIPIENT);
    }

    /**
     * Get email sender identity
     */
    public function getEmailSender(): string
    {
        return $this->scopeConfig->getValue(self::XML_PATH_EMAIL_SENDER) ?? 'general';
    }

    /**
     * Get email template identifier
     */
    public function getEmailTemplate(): string
    {
        return $this->scopeConfig->getValue(self::XML_PATH_EMAIL_TEMPLATE) ?? 'samjuk_security_alerting_email_template';
    }

    /**
     * Get minimum severity for email alerts
     */
    public function getEmailSeverityThreshold(): string
    {
        return $this->scopeConfig->getValue(self::XML_PATH_EMAIL_SEVERITY_THRESHOLD) ?? Severity::HIGH;
    }

    /**
     * Check if Slack alerting is enabled
     */
    public function isSlackEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_SLACK_ENABLED);
    }

    /**
     * Get Slack webhook URL
     */
    public function getSlackWebhookUrl(): ?string
    {
        return $this->readWebhookUrl(self::XML_PATH_SLACK_WEBHOOK_URL);
    }

    public function getDiscordProject(): string
    {
        return trim((string) $this->scopeConfig->getValue('samjuk_security/alerting/discord_project'));
    }

    public function getDiscordEnvironment(): string
    {
        return trim((string) $this->scopeConfig->getValue('samjuk_security/alerting/discord_environment'));
    }

    public function getDiscordStoreHost(): string
    {
        foreach (['web/secure/base_url', 'web/unsecure/base_url'] as $path) {
            $host = parse_url((string) $this->scopeConfig->getValue($path), PHP_URL_HOST);
            if ($host) {
                return $host;
            }
        }
        return 'Magento';
    }

    /**
     * Get minimum severity for Slack alerts
     */
    public function getSlackSeverityThreshold(): string
    {
        return $this->scopeConfig->getValue(self::XML_PATH_SLACK_SEVERITY_THRESHOLD) ?? Severity::HIGH;
    }

    /**
     * Check if webhook alerting is enabled
     */
    public function isWebhookEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_WEBHOOK_ENABLED);
    }

    /**
     * Get webhook URL
     */
    public function getWebhookUrl(): ?string
    {
        return $this->readWebhookUrl(self::XML_PATH_WEBHOOK_URL);
    }

    private function readWebhookUrl(string $path): ?string
    {
        $value = trim((string) $this->scopeConfig->getValue($path));
        if ($value === '') {
            return null;
        }
        // Environment overrides and pre-upgrade rows can already be plain URLs.
        if (!WebhookUrl::isPlain($value)) {
            try {
                $value = (string) $this->encryptor->decrypt($value);
            } catch (\Exception) {
                return null;
            }
        }
        return WebhookUrl::isPlain($value) ? $value : null;
    }

    /**
     * Get webhook secret for signature verification
     */
    public function getWebhookSecret(): ?string
    {
        // Stored via the Encrypted backend model, so decrypt before use
        $value = $this->scopeConfig->getValue(self::XML_PATH_WEBHOOK_SECRET);
        return $value ? $this->encryptor->decrypt($value) : null;
    }

    /**
     * Get minimum severity for webhook alerts
     */
    public function getWebhookSeverityThreshold(): string
    {
        return $this->scopeConfig->getValue(self::XML_PATH_WEBHOOK_SEVERITY_THRESHOLD) ?? Severity::MEDIUM;
    }

    public function isCriticalSyncEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_CRITICAL_SYNC);
    }

    public function getAlertCap(): int
    {
        return $this->jittered(self::XML_PATH_ALERT_CAP, 0);
    }

    public function getAlertCapWindow(): int
    {
        return $this->jittered(self::XML_PATH_ALERT_CAP_WINDOW, 60);
    }

    public function getBlocklistLogThrottle(): int
    {
        return $this->jittered(self::XML_PATH_BLOCKLIST_LOG_THROTTLE, 60);
    }

    private function jittered(string $path, int $min): int
    {
        $value = $this->scopeConfig->getValue($path);
        return max($min, is_numeric($value) ? (int) $value : (int) $this->jitter->jitter($path, self::JITTERED[$path]));
    }

    public function isHeartbeatEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_HEARTBEAT_ENABLED);
    }

    public function isJsonlEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_JSONL_ENABLED);
    }

    /**
     * File name inside var/log. Anything that is not a plain file name falls back to the default.
     */
    public function getJsonlFile(): string
    {
        $value = (string) $this->scopeConfig->getValue(self::XML_PATH_JSONL_FILE);
        $value = preg_replace('#^(\./)?var/log/#', '', trim($value));
        return preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]*$/', (string) $value) ? $value : self::DEFAULT_JSONL_FILE;
    }

    /**
     * Get retention days for a severity level
     */
    public function getRetentionDays(string $severity): int
    {
        $path = match ($severity) {
            Severity::CRITICAL => self::XML_PATH_RETENTION_CRITICAL,
            Severity::HIGH => self::XML_PATH_RETENTION_HIGH,
            Severity::MEDIUM => self::XML_PATH_RETENTION_MEDIUM,
            Severity::LOW => self::XML_PATH_RETENTION_LOW,
            Severity::INFO => self::XML_PATH_RETENTION_INFO,
            default => null,
        };

        if ($path === null) {
            return 30;
        }

        $value = $this->scopeConfig->getValue($path);
        return $value !== null && $value !== '' ? max(0, (int) $value) : self::DEFAULT_RETENTION[$severity];
    }

    /**
     * Get all retention settings
     */
    public function getAllRetentionSettings(): array
    {
        return [
            Severity::CRITICAL => $this->getRetentionDays(Severity::CRITICAL),
            Severity::HIGH => $this->getRetentionDays(Severity::HIGH),
            Severity::MEDIUM => $this->getRetentionDays(Severity::MEDIUM),
            Severity::LOW => $this->getRetentionDays(Severity::LOW),
            Severity::INFO => $this->getRetentionDays(Severity::INFO),
        ];
    }
}
