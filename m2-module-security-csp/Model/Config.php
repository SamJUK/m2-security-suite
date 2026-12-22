<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;
use SamJUK\SecurityBase\Api\JitteredConfigInterface;
use SamJUK\SecurityBase\Service\InstallJitter;

class Config implements JitteredConfigInterface
{
    public const MODULE = 'csp';

    private const PREFIX = 'samjuk_security_csp/';

    private const JITTERED = [
        self::PREFIX . 'ingest/rate_per_minute' => 60,
    ];

    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly InstallJitter $jitter
    ) {
    }

    public function getJitteredDefaults(): array
    {
        return self::JITTERED;
    }

    /**
     * @return string[]
     */
    public function getPaymentPaths(): array
    {
        return array_map(fn ($path) => trim($path, '/'), $this->lines('general/payment_paths'));
    }

    /**
     * @return string[]
     */
    public function getSkimmerDomains(): array
    {
        return $this->lines('general/skimmer_domains');
    }

    public function isIngestEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::PREFIX . 'ingest/enabled');
    }

    public function getRatePerMinute(): int
    {
        $path = self::PREFIX . 'ingest/rate_per_minute';
        return $this->positiveInt('ingest/rate_per_minute', (int) $this->jitter->jitter($path, self::JITTERED[$path]));
    }

    /**
     * @return string[]
     */
    public function getIgnoredHosts(): array
    {
        return $this->lines('ingest/ignored_hosts');
    }

    public function getNewOriginDays(): int
    {
        return $this->positiveInt('ingest/new_origin_days', 30);
    }

    public function getAlertsPerHour(): int
    {
        return $this->positiveInt('ingest/alerts_per_hour', 30);
    }

    public function getRetentionDays(): int
    {
        return $this->positiveInt('ingest/retention_days', 30);
    }

    public function isPageScanEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::PREFIX . 'page_scan/enabled');
    }

    /**
     * @return string[]
     */
    public function getScanPaths(): array
    {
        return array_map(fn ($path) => ltrim($path, '/'), $this->lines('page_scan/paths', false));
    }

    public function getScanProductSku(): string
    {
        return trim((string) $this->scopeConfig->getValue(self::PREFIX . 'page_scan/product_sku'));
    }

    /**
     * @return string[]
     */
    public function getTrustedHosts(): array
    {
        return $this->lines('page_scan/trusted_hosts');
    }

    public function getScanTimeout(): int
    {
        return min(60, $this->positiveInt('page_scan/timeout', 10));
    }

    public function isGuardEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::PREFIX . 'guard/enabled');
    }

    /**
     * Path is lower-cased without query; payment when it equals an entry or sits under it.
     */
    public function isPaymentPath(string $path): bool
    {
        $path = strtolower(trim($path, '/'));
        foreach ($this->getPaymentPaths() as $entry) {
            $entry = strtolower($entry);
            if ($entry !== '' && ($path === $entry || str_starts_with($path, $entry . '/'))) {
                return true;
            }
        }
        return false;
    }

    /**
     * @return string[]
     */
    private function lines(string $path, bool $lowercase = true): array
    {
        $raw = (string) $this->scopeConfig->getValue(self::PREFIX . $path);
        $lines = preg_split('/[\r\n,]+/', $lowercase ? strtolower($raw) : $raw) ?: [];
        return array_values(array_filter(array_map('trim', $lines), fn ($line) => $line !== ''));
    }

    private function positiveInt(string $path, int $default): int
    {
        $value = (int) $this->scopeConfig->getValue(self::PREFIX . $path);
        return $value > 0 ? $value : $default;
    }
}
