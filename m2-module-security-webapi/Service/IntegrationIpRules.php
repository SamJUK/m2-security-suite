<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Service;

use Magento\Framework\App\Cache\Type\Config as ConfigCache;
use Magento\Framework\App\ResourceConnection;

class IntegrationIpRules
{
    private const CACHE_KEY = 'samjuk_security_webapi_integration_ip_rules';
    private const TABLE = 'samjuk_security_api_allowed_ips';

    /** @var array<int, string[]>|null integration id (0 = every integration) => CIDRs */
    private ?array $rules = null;

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly ConfigCache $cache
    ) {
    }

    /**
     * @return string[] CIDRs that apply to the integration; empty means no restriction
     */
    public function forIntegration(int $integrationId): array
    {
        $rules = $this->load();
        return array_merge($rules[$integrationId] ?? [], $rules[0] ?? []);
    }

    public function invalidate(): void
    {
        $this->rules = null;
        $this->cache->remove(self::CACHE_KEY);
    }

    /**
     * @return array<int, string[]>
     */
    private function load(): array
    {
        if ($this->rules !== null) {
            return $this->rules;
        }

        $cached = $this->cache->load(self::CACHE_KEY);
        if (is_string($cached)) {
            $decoded = json_decode($cached, true);
            if (is_array($decoded)) {
                return $this->rules = $decoded;
            }
        }

        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->from($this->resource->getTableName(self::TABLE), ['integration_id', 'ip_cidr'])
            ->where('is_active = ?', 1);

        $rules = [];
        foreach ($connection->fetchAll($select) as $row) {
            $rules[(int) $row['integration_id']][] = (string) $row['ip_cidr'];
        }

        $this->cache->save((string) json_encode($rules), self::CACHE_KEY, [ConfigCache::CACHE_TAG]);
        return $this->rules = $rules;
    }
}
