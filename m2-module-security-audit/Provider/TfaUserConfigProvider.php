<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Provider;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Module\Manager as ModuleManager;
use SamJUK\SecurityAudit\Api\SnapshotProviderInterface;
use SamJUK\SecurityAudit\Service\SecretHasher;

/**
 * Per-admin 2FA state. encoded_config holds the TOTP secret and activation flags, encrypted;
 * replacing it by SQL is how a victim's second factor is taken over.
 */
class TfaUserConfigProvider implements SnapshotProviderInterface
{
    public const TYPE = 'tfa_user_config';
    private const TABLE = 'tfa_user_config';

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly SecretHasher $secrets,
        private readonly ModuleManager $moduleManager
    ) {
    }

    public function getType(): string
    {
        return self::TYPE;
    }

    public function snapshot(array $entityIds = []): iterable
    {
        $connection = $this->resource->getConnection();
        $table = $this->resource->getTableName(self::TABLE);
        if (!$this->moduleManager->isEnabled('Magento_TwoFactorAuth') || !$connection->isTableExists($table)) {
            return;
        }

        $select = $connection->select()
            ->from($table, ['user_id', 'encoded_providers', 'encoded_config', 'default_provider'])
            ->order('user_id');
        if ($entityIds) {
            $select->where('user_id IN (?)', array_map('intval', $entityIds));
        }

        foreach ($connection->fetchAll($select) as $row) {
            $row['encoded_config'] = $this->secrets->hashEncrypted($row['encoded_config']);
            yield (string) $row['user_id'] => $row;
        }
    }

    public function describe(array $canonical): string
    {
        return sprintf('2FA config for admin user id %s', $canonical['user_id'] ?? '?');
    }
}
