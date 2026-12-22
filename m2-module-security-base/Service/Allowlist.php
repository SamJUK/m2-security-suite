<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service;

use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\IpAddress;
use SamJUK\SecurityBase\Model\ResourceModel\AllowlistEntry as AllowlistEntryResource;

/**
 * Addresses that are never blocked: loopback/private/reserved ranges, trusted proxies,
 * configured admin IPs, the allowlist table and (when enabled) verified search-engine crawlers.
 */
class Allowlist
{
    public const REASON_RESERVED = 'reserved';
    public const REASON_TRUSTED_PROXY = 'trusted_proxy';
    public const REASON_ADMIN_IP = 'admin_ip';
    public const REASON_ALLOWLIST = 'allowlist';
    public const REASON_SEARCH_ENGINE = 'search_engine';

    private const CACHE_KEY = 'samjuk_alw';
    private const CACHE_LIFETIME = 300;

    public function __construct(
        private readonly Config $config,
        private readonly AllowlistEntryResource $resource,
        private readonly ListCache $listCache,
        private readonly SearchEngineVerifier $searchEngineVerifier
    ) {
    }

    public function isAllowlisted(string $ip, ?string $userAgent = null): bool
    {
        return $this->match($ip, $userAgent) !== null;
    }

    /**
     * Why the address is allowlisted, or null. DNS is only touched when the user agent claims a crawler.
     */
    public function match(string $ip, ?string $userAgent = null): ?string
    {
        return $this->staticMatch($ip)
            ?? ($this->isVerifiedSearchEngine($ip, $userAgent) ? self::REASON_SEARCH_ENGINE : null);
    }

    public function staticMatch(string $ip): ?string
    {
        $ip = IpAddress::canonicalise($ip);
        return match (true) {
            $ip === null, IpAddress::isPrivateOrReserved($ip) => self::REASON_RESERVED,
            IpAddress::inAnyCidr($ip, $this->config->getTrustedProxies()) => self::REASON_TRUSTED_PROXY,
            IpAddress::inAnyCidr($ip, $this->config->getAdminIps()) => self::REASON_ADMIN_IP,
            IpAddress::inAnyCidr($ip, $this->entries()) => self::REASON_ALLOWLIST,
            default => null,
        };
    }

    public function isVerifiedSearchEngine(string $ip, ?string $userAgent): bool
    {
        return $userAgent !== null
            && $this->config->isSearchEngineVerificationEnabled()
            && $this->searchEngineVerifier->isVerified($ip, $userAgent);
    }

    /**
     * @return string[]
     */
    private function entries(): array
    {
        $cached = $this->listCache->load(self::CACHE_KEY);
        if ($cached !== false) {
            return json_decode($cached, true) ?: [];
        }

        $entries = $this->resource->getActiveValues();
        $this->listCache->save(self::CACHE_KEY, (string) json_encode($entries), self::CACHE_LIFETIME);
        return $entries;
    }
}
