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
 * logdate, lognum, failures_num, first_failure, modified, reload_acl_flag and extra are left
 * out: core rewrites them by direct SQL on every login, failed login and config fieldset toggle.
 */
class AdminUserProvider implements SnapshotProviderInterface
{
    public const TYPE = 'admin_user';

    private const COLUMNS = [
        'user_id', 'username', 'email', 'firstname', 'lastname', 'is_active', 'password',
        'rp_token', 'rp_token_created_at', 'lock_expires', 'interface_locale',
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
            ->from($this->resource->getTableName('admin_user'), self::COLUMNS)
            ->order('user_id');
        if ($entityIds) {
            $select->where('user_id IN (?)', array_map('intval', $entityIds));
        }
        $users = $connection->fetchAll($select);
        if (!$users) {
            return;
        }

        $roles = $this->roles(array_column($users, 'user_id'));
        foreach ($users as $user) {
            $id = (string) $user['user_id'];
            $user['password'] = $this->secrets->hash($user['password']);
            $user['rp_token'] = $this->secrets->hashEncrypted($user['rp_token']);
            $user['role_id'] = isset($roles[$id]) ? implode(',', array_keys($roles[$id])) : null;
            $user['role_name'] = isset($roles[$id]) ? implode(',', $roles[$id]) : null;
            yield $id => $user;
        }
    }

    public function describe(array $canonical): string
    {
        return sprintf("Admin user '%s' (id %s)", $canonical['username'] ?? '?', $canonical['user_id'] ?? '?');
    }

    /**
     * @return array<string, array<string, string>> user id => [parent role id => role name]
     */
    private function roles(array $userIds): array
    {
        $connection = $this->resource->getConnection();
        $table = $this->resource->getTableName('authorization_role');
        $rows = $connection->fetchAll(
            $connection->select()
                ->from(['u' => $table], ['user_id', 'parent_id'])
                ->joinLeft(['g' => $table], 'g.role_id = u.parent_id', ['role_name'])
                ->where('u.role_type = ?', 'U')
                ->where('u.user_type = ?', (string) UserContextInterface::USER_TYPE_ADMIN)
                ->where('u.user_id IN (?)', array_map('intval', $userIds))
                ->order(['u.user_id', 'u.parent_id'])
        );

        $roles = [];
        foreach ($rows as $row) {
            $roles[(string) $row['user_id']][(string) $row['parent_id']] = (string) $row['role_name'];
        }
        return $roles;
    }
}
