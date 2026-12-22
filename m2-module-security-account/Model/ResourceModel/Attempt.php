<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Model\ResourceModel;

use Magento\Framework\DB\Sql\Expression;
use Magento\Framework\Model\ResourceModel\Db\AbstractDb;

class Attempt extends AbstractDb
{
    public const TABLE = 'samjuk_security_account_attempt';

    public const ACTION_LOGIN = 'login';
    public const ACTION_RESET = 'reset';
    public const ACTION_REGISTER = 'register';

    public const OUTCOME_SUCCESS = 'success';
    public const OUTCOME_FAILURE = 'failure';
    public const OUTCOME_LOCKED = 'locked';

    public const FAILED = [self::OUTCOME_FAILURE, self::OUTCOME_LOCKED];

    protected function _construct()
    {
        $this->_init(self::TABLE, 'attempt_id');
    }

    public function insert(array $row): void
    {
        $this->getConnection()->insert($this->getMainTable(), $row);
    }

    /**
     * @param array<string, scalar|array> $filters column => value, or column => [values] for IN
     */
    public function count(array $filters, int $since, ?string $distinct = null, ?string $excludeUsernameHash = null): int
    {
        $connection = $this->getConnection();
        $column = $distinct === null ? '*' : 'DISTINCT ' . $connection->quoteIdentifier($distinct);
        $select = $connection->select()
            ->from($this->getMainTable(), [new Expression('COUNT(' . $column . ')')])
            ->where('created_at >= ?', gmdate('Y-m-d H:i:s', $since));
        foreach ($filters as $field => $value) {
            $select->where($connection->quoteIdentifier($field) . (is_array($value) ? ' IN (?)' : ' = ?'), $value);
        }
        if ($excludeUsernameHash !== null) {
            $select->where('username_hash <> ?', $excludeUsernameHash);
        }

        return (int) $connection->fetchOne($select);
    }

    /**
     * @return string[] distinct IPs an admin logged in from since the given time
     */
    public function adminSuccessIps(int $userId, int $since): array
    {
        $connection = $this->getConnection();
        return $connection->fetchCol(
            $connection->select()
                ->distinct()
                ->from($this->getMainTable(), ['ip'])
                ->where('action = ?', self::ACTION_LOGIN)
                ->where('kind = ?', 'admin')
                ->where('outcome = ?', self::OUTCOME_SUCCESS)
                ->where('user_id = ?', $userId)
                ->where('created_at >= ?', gmdate('Y-m-d H:i:s', $since))
        );
    }

    public function deleteOlderThan(int $timestamp): int
    {
        return $this->getConnection()->delete(
            $this->getMainTable(),
            ['created_at < ?' => gmdate('Y-m-d H:i:s', $timestamp)]
        );
    }
}
