<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Service;

use Magento\Framework\App\ResourceConnection;

class IntegrationIpSeen
{
    public const WINDOW_SECONDS = 30 * 86400;

    private const TABLE = 'samjuk_security_webapi_integration_ip_seen';

    public function __construct(
        private readonly ResourceConnection $resource
    ) {
    }

    public function purgeExpired(): void
    {
        $this->resource->getConnection()->delete(
            $this->resource->getTableName(self::TABLE),
            ['last_seen < ?' => gmdate('Y-m-d H:i:s', time() - self::WINDOW_SECONDS)]
        );
    }

    /**
     * Records the sighting and reports whether the IP is new for the integration within the window.
     */
    public function touch(int $integrationId, string $ip, int $windowSeconds, int $now): bool
    {
        $connection = $this->resource->getConnection();
        $table = $this->resource->getTableName(self::TABLE);

        $lastSeen = $connection->fetchOne(
            $connection->select()
                ->from($table, ['last_seen'])
                ->where('integration_id = ?', $integrationId)
                ->where('ip = ?', $ip)
        );

        $timestamp = gmdate('Y-m-d H:i:s', $now);
        $connection->insertOnDuplicate(
            $table,
            ['integration_id' => $integrationId, 'ip' => $ip, 'first_seen' => $timestamp, 'last_seen' => $timestamp],
            ['last_seen']
        );

        return $lastSeen === false || strtotime($lastSeen . ' UTC') < $now - $windowSeconds;
    }
}
