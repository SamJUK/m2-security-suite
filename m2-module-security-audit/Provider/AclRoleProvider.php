<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Provider;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\ResourceConnection;
use SamJUK\SecurityAudit\Api\SnapshotProviderInterface;

/**
 * Group roles: name, granted resources and member admin users. Deny rows are the default and
 * are left out; a deny flipped to allow shows up as an added resource.
 */
class AclRoleProvider implements SnapshotProviderInterface
{
    public const TYPE = 'acl_role';

    public function __construct(
        private readonly ResourceConnection $resource
    ) {
    }

    public function getType(): string
    {
        return self::TYPE;
    }

    public function snapshot(array $entityIds = []): iterable
    {
        $connection = $this->resource->getConnection();
        $roleTable = $this->resource->getTableName('authorization_role');
        $select = $connection->select()
            ->from($roleTable, ['role_id', 'role_name', 'parent_id'])
            ->where('role_type = ?', 'G')
            ->order('role_id');
        if ($entityIds) {
            $select->where('role_id IN (?)', array_map('intval', $entityIds));
        }
        $roles = $connection->fetchAll($select);
        if (!$roles) {
            return;
        }

        $roleIds = array_map('intval', array_column($roles, 'role_id'));
        $allowed = self::group($connection->fetchAll(
            $connection->select()
                ->from($this->resource->getTableName('authorization_rule'), ['role_id', 'resource_id'])
                ->where('role_id IN (?)', $roleIds)
                ->where('permission = ?', 'allow')
        ), 'role_id', 'resource_id');
        $users = self::group($connection->fetchAll(
            $connection->select()
                ->from($roleTable, ['parent_id', 'user_id'])
                ->where('role_type = ?', 'U')
                ->where('user_type = ?', (string) UserContextInterface::USER_TYPE_ADMIN)
                ->where('parent_id IN (?)', $roleIds)
        ), 'parent_id', 'user_id');

        foreach ($roles as $role) {
            $id = (string) $role['role_id'];
            yield $id => [
                'role_id' => $id,
                'role_name' => $role['role_name'],
                'parent_id' => $role['parent_id'],
                'resources' => $allowed[$id] ?? [],
                'user_ids' => $users[$id] ?? [],
            ];
        }
    }

    public function describe(array $canonical): string
    {
        return sprintf("ACL role '%s' (id %s)", $canonical['role_name'] ?? '?', $canonical['role_id'] ?? '?');
    }

    /**
     * @return array<string, string[]> sorted, so row order never reads as a change
     */
    public static function group(array $rows, string $key, string $value): array
    {
        $grouped = [];
        foreach ($rows as $row) {
            $grouped[(string) $row[$key]][] = (string) $row[$value];
        }
        foreach ($grouped as &$values) {
            $values = array_values(array_unique($values));
            sort($values, SORT_NATURAL);
        }
        return $grouped;
    }
}
