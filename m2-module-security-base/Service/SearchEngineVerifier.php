<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service;

use Magento\Framework\App\CacheInterface;
use SamJUK\SecurityBase\Model\IpAddress;

/**
 * Confirms a crawler by reverse DNS plus forward confirmation, as the search engines document.
 * The user agent alone proves nothing; results are cached for 24 hours per IP.
 */
class SearchEngineVerifier
{
    private const CACHE_PREFIX = 'samjuk_sev_';
    private const CACHE_LIFETIME = 86400;

    private const CRAWLERS = [
        'googlebot' => ['.googlebot.com', '.google.com', '.googleusercontent.com'],
        'bingbot' => ['.search.msn.com'],
        'applebot' => ['.applebot.apple.com'],
    ];

    public function __construct(
        private readonly CacheInterface $cache
    ) {
    }

    public function claimedCrawler(?string $userAgent): ?string
    {
        $userAgent = strtolower((string) $userAgent);
        foreach (array_keys(self::CRAWLERS) as $crawler) {
            if (str_contains($userAgent, $crawler)) {
                return $crawler;
            }
        }
        return null;
    }

    public function isVerified(string $ip, ?string $userAgent): bool
    {
        $crawler = $this->claimedCrawler($userAgent);
        $ip = IpAddress::canonicalise($ip);
        if ($crawler === null || $ip === null) {
            return false;
        }

        $key = self::CACHE_PREFIX . sha1($crawler . '|' . $ip);
        $cached = $this->cache->load($key);
        if ($cached !== false) {
            return $cached === '1';
        }

        $verified = $this->verify($ip, self::CRAWLERS[$crawler]);
        $this->cache->save($verified ? '1' : '0', $key, [], self::CACHE_LIFETIME);
        return $verified;
    }

    /**
     * @param string[] $suffixes
     */
    private function verify(string $ip, array $suffixes): bool
    {
        $host = strtolower(rtrim((string) $this->reverseLookup($ip), '.'));
        if ($host === '' || $host === $ip) {
            return false;
        }

        $suffixMatch = false;
        foreach ($suffixes as $suffix) {
            if (str_ends_with($host, $suffix)) {
                $suffixMatch = true;
                break;
            }
        }
        if (!$suffixMatch) {
            return false;
        }

        foreach ($this->forwardLookup($host, IpAddress::isIpv6($ip)) as $address) {
            if (IpAddress::canonicalise($address) === $ip) {
                return true;
            }
        }
        return false;
    }

    protected function reverseLookup(string $ip): ?string
    {
        $host = @gethostbyaddr($ip);
        return is_string($host) ? $host : null;
    }

    /**
     * @return string[]
     */
    protected function forwardLookup(string $host, bool $ipv6): array
    {
        if (!$ipv6) {
            return @gethostbynamel($host) ?: [];
        }

        $records = @dns_get_record($host, DNS_AAAA) ?: [];
        return array_column($records, 'ipv6');
    }
}
