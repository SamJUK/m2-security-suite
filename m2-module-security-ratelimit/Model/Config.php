<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Model;

use Magento\Framework\App\Area;
use Magento\Framework\App\Config\ScopeConfigInterface;
use SamJUK\SecurityBase\Api\JitteredConfigInterface;
use SamJUK\SecurityBase\Model\Config as BaseConfig;
use SamJUK\SecurityBase\Service\InstallJitter;

class Config implements JitteredConfigInterface
{
    public const MODULE = 'ratelimit';
    public const MODE_LOG = 'log';
    public const MODE_BLOCK = 'block';
    public const XML_PATH_ENABLED = 'samjuk_security_ratelimit/general/enabled';
    public const XML_PATH_SLUG = 'samjuk_security_ratelimit/honeypot/slug';

    private const PREFIX = 'samjuk_security_ratelimit/';

    /** @var array<string, float>|null */
    private ?array $costMap = null;

    private const JITTERED = [
        self::PREFIX . 'general/window_seconds' => 60,
        self::PREFIX . 'general/budget' => 60.0,
    ];

    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly InstallJitter $jitter,
        private readonly BaseConfig $baseConfig
    ) {
    }

    public function getJitteredDefaults(): array
    {
        return self::JITTERED;
    }

    public function isEnabled(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_ENABLED);
    }

    public function getMode(): string
    {
        return $this->scopeConfig->getValue(self::PREFIX . 'general/mode') === self::MODE_BLOCK ? self::MODE_BLOCK : self::MODE_LOG;
    }

    /**
     * Block mode refuses requests only in the areas listed. GraphQL and REST are off by default:
     * a headless storefront or an SSR server sends every shopper's traffic from a few IPs.
     */
    public function isBlockingIn(string $area): bool
    {
        if ($this->getMode() !== self::MODE_BLOCK) {
            return false;
        }
        $areas = explode(',', (string) $this->scopeConfig->getValue(self::PREFIX . 'general/block_areas'));
        return in_array($area, array_map('trim', $areas), true);
    }

    public function getWindowSeconds(): int
    {
        return max(1, (int) $this->jittered(self::PREFIX . 'general/window_seconds'));
    }

    public function getBudget(): float
    {
        return max(0.1, (float) $this->jittered(self::PREFIX . 'general/budget'));
    }

    public function getDefaultCost(): float
    {
        $value = $this->scopeConfig->getValue(self::PREFIX . 'costs/default_cost');
        return $value === null || $value === '' ? 1.0 : max(0.0, (float) $value);
    }

    /**
     * Longest entry that equals the key or is a whole-segment prefix of it; otherwise the
     * default cost. Keys and entries are lower case.
     */
    public function getCostFor(string $key): float
    {
        $best = null;
        $bestLength = -1;
        foreach ($this->getCostMap() as $entry => $cost) {
            if (($key === $entry || str_starts_with($key, $entry . '/')) && strlen($entry) > $bestLength) {
                $best = $cost;
                $bestLength = strlen($entry);
            }
        }
        return $best ?? $this->getDefaultCost();
    }

    /**
     * @return array<string, float>
     */
    public function getCostMap(): array
    {
        if ($this->costMap !== null) {
            return $this->costMap;
        }
        $this->costMap = [];
        $raw = (string) $this->scopeConfig->getValue(self::PREFIX . 'costs/cost_map');
        foreach (preg_split('/[\r\n]+/', $raw) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || $line[0] === '#' || !str_contains($line, '=')) {
                continue;
            }
            [$entry, $cost] = array_map('trim', explode('=', $line, 2));
            $entry = strtolower(trim($entry, '/'));
            if ($entry !== '' && is_numeric($cost)) {
                $this->costMap[$entry] = max(0.0, (float) $cost);
            }
        }
        return $this->costMap;
    }

    public function isHoneypotEnabled(): bool
    {
        return $this->isEnabled() && $this->scopeConfig->isSetFlag(self::PREFIX . 'honeypot/enabled');
    }

    /**
     * The admin's value, or one derived from the install secret. An invalid admin value disables
     * the honeypot rather than falling back, so a typo is visible.
     */
    public function getHoneypotSlug(): string
    {
        $slug = strtolower(trim((string) $this->scopeConfig->getValue(self::XML_PATH_SLUG), '/ '));
        if ($slug === '') {
            return substr(hash_hmac('sha256', 'samjuk-ratelimit-honeypot-v1', $this->baseConfig->getInstallSecret()), 0, 16);
        }
        return preg_match('~^[a-z0-9][a-z0-9-]{7,63}$~', $slug) ? $slug : '';
    }

    public function getBlockTtl(): int
    {
        return max(60, (int) ($this->scopeConfig->getValue(self::PREFIX . 'honeypot/block_ttl') ?: 3600));
    }

    /**
     * @return array{server: string, port: int, database: int}|null null falls back to the cache backend
     */
    public function getBackend(): ?array
    {
        $server = trim((string) $this->scopeConfig->getValue(self::PREFIX . 'backend/server'));
        if ($server === '') {
            return null;
        }
        return [
            'server' => $server,
            'port' => (int) ($this->scopeConfig->getValue(self::PREFIX . 'backend/port') ?: 6379),
            'database' => (int) $this->scopeConfig->getValue(self::PREFIX . 'backend/database'),
        ];
    }

    private function jittered(string $path): int|float
    {
        $value = $this->scopeConfig->getValue($path);
        return is_numeric($value) && $value > 0 ? $value + 0 : $this->jitter->jitter($path, self::JITTERED[$path]);
    }

    public static function areas(): array
    {
        return [Area::AREA_FRONTEND, Area::AREA_WEBAPI_REST, Area::AREA_GRAPHQL];
    }
}
