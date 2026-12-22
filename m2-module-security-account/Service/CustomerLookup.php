<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Service;

use Magento\Framework\App\ResourceConnection;

/**
 * Resolves the targeted account when an alert fires, so the alert names a customer id rather
 * than an email. Only called on alerts, never per attempt.
 */
class CustomerLookup
{
    public function __construct(
        private readonly ResourceConnection $resource
    ) {
    }

    /**
     * @return int[]
     */
    public function idsByEmail(mixed $email): array
    {
        if (!is_scalar($email) || trim((string) $email) === '') {
            return [];
        }
        $connection = $this->resource->getConnection();
        return array_map('intval', $connection->fetchCol(
            $connection->select()
                ->from($this->resource->getTableName('customer_entity'), ['entity_id'])
                ->where('email = ?', trim((string) $email))
                ->limit(10)
        ));
    }
}
