<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Provider;

use Magento\Framework\App\ResourceConnection;
use SamJUK\SecurityAudit\Api\SnapshotProviderInterface;
use SamJUK\SecurityAudit\Service\SecretHasher;

/**
 * Every access token, with or without an integration: a row inserted for an admin or an
 * existing consumer is API persistence that survives a password reset.
 */
class OauthTokenProvider implements SnapshotProviderInterface
{
    public const TYPE = 'oauth_token';

    private const COLUMNS = [
        'entity_id', 'consumer_id', 'admin_id', 'customer_id', 'user_type', 'type', 'revoked', 'authorized',
        'token', 'secret', 'created_at',
    ];

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly SecretHasher $secrets
    ) {
    }

    public function getType(): string
    {
        return self::TYPE;
    }

    public function snapshot(array $entityIds = []): iterable
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->from($this->resource->getTableName('oauth_token'), self::COLUMNS)
            ->where('type = ?', 'access')
            ->order('entity_id');
        if ($entityIds) {
            $select->where('entity_id IN (?)', array_map('intval', $entityIds));
        }

        foreach ($connection->fetchAll($select) as $row) {
            $row['token'] = $this->secrets->hash($row['token']);
            $row['secret'] = $this->secrets->hashEncrypted($row['secret']);
            yield (string) $row['entity_id'] => $row;
        }
    }

    public function describe(array $canonical): string
    {
        $owner = match (true) {
            !empty($canonical['admin_id']) => 'admin ' . $canonical['admin_id'],
            !empty($canonical['customer_id']) => 'customer ' . $canonical['customer_id'],
            !empty($canonical['consumer_id']) => 'consumer ' . $canonical['consumer_id'],
            default => 'no owner',
        };
        return sprintf('OAuth access token %s (%s)', $canonical['entity_id'] ?? '?', $owner);
    }
}
