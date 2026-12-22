<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Provider;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\ResourceConnection;
use SamJUK\SecurityAudit\Api\SnapshotProviderInterface;
use SamJUK\SecurityAudit\Service\SecretHasher;

/**
 * Integration row, its OAuth consumer, its access tokens and its ACL (the U role with
 * user_type 1 and that role's allow rules).
 */
class IntegrationProvider implements SnapshotProviderInterface
{
    public const TYPE = 'integration';

    private const COLUMNS = [
        'integration_id', 'name', 'email', 'endpoint', 'status', 'setup_type', 'consumer_id', 'identity_link_url',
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
            ->from($this->resource->getTableName('integration'), self::COLUMNS)
            ->order('integration_id');
        if ($entityIds) {
            $select->where('integration_id IN (?)', array_map('intval', $entityIds));
        }
        $integrations = $connection->fetchAll($select);
        if (!$integrations) {
            return;
        }

        $consumerIds = array_values(array_filter(array_map('intval', array_column($integrations, 'consumer_id'))));
        $consumers = $this->consumers($consumerIds);
        $tokens = $this->tokens($consumerIds);
        $acl = $this->acl(array_map('intval', array_column($integrations, 'integration_id')));

        foreach ($integrations as $integration) {
            $id = (string) $integration['integration_id'];
            $consumerId = (string) $integration['consumer_id'];
            yield $id => $integration + [
                'consumer' => $consumers[$consumerId] ?? null,
                'tokens' => $tokens[$consumerId] ?? [],
                'resources' => $acl[$id] ?? [],
            ];
        }
    }

    public function describe(array $canonical): string
    {
        return sprintf("Integration '%s' (id %s)", $canonical['name'] ?? '?', $canonical['integration_id'] ?? '?');
    }

    private function consumers(array $consumerIds): array
    {
        if (!$consumerIds) {
            return [];
        }
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()
                ->from(
                    $this->resource->getTableName('oauth_consumer'),
                    ['entity_id', 'name', 'key', 'secret', 'callback_url', 'rejected_callback_url', 'updated_at']
                )
                ->where('entity_id IN (?)', $consumerIds)
        );

        $consumers = [];
        foreach ($rows as $row) {
            $row['key'] = $this->secrets->hash($row['key']);
            $row['secret'] = $this->secrets->hashEncrypted($row['secret']);
            $consumers[(string) $row['entity_id']] = $row;
        }
        return $consumers;
    }

    private function tokens(array $consumerIds): array
    {
        if (!$consumerIds) {
            return [];
        }
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()
                ->from(
                    $this->resource->getTableName('oauth_token'),
                    ['entity_id', 'consumer_id', 'type', 'revoked', 'authorized', 'admin_id', 'customer_id', 'token', 'secret', 'created_at']
                )
                ->where('consumer_id IN (?)', $consumerIds)
                ->where('type = ?', 'access')
                ->order('entity_id')
        );

        $tokens = [];
        foreach ($rows as $row) {
            $row['token'] = $this->secrets->hash($row['token']);
            $row['secret'] = $this->secrets->hashEncrypted($row['secret']);
            $tokens[(string) $row['consumer_id']][(string) $row['entity_id']] = $row;
        }
        return $tokens;
    }

    private function acl(array $integrationIds): array
    {
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()
                ->from(['r' => $this->resource->getTableName('authorization_role')], ['user_id'])
                ->join(['a' => $this->resource->getTableName('authorization_rule')], 'a.role_id = r.role_id', ['resource_id'])
                ->where('r.role_type = ?', 'U')
                ->where('r.user_type = ?', (string) UserContextInterface::USER_TYPE_INTEGRATION)
                ->where('r.user_id IN (?)', $integrationIds)
                ->where('a.permission = ?', 'allow')
        );
        return AclRoleProvider::group($rows, 'user_id', 'resource_id');
    }
}
