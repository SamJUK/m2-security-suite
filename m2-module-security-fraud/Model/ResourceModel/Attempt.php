<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Model\ResourceModel;

use Magento\Framework\DB\Sql\Expression;
use Magento\Framework\Model\ResourceModel\Db\AbstractDb;

class Attempt extends AbstractDb
{
    public const TABLE = 'samjuk_security_fraud_attempt';

    public const OUTCOME_ATTEMPTED = 'attempted';
    public const OUTCOME_FAILED = 'failed';
    public const OUTCOME_PLACED = 'placed';
    public const OUTCOME_BLOCKED = 'blocked';

    public const CHANNEL_WEB = 'web';
    public const CHANNEL_REST = 'rest';
    public const CHANNEL_SOAP = 'soap';
    public const CHANNEL_GRAPHQL = 'graphql';
    public const CHANNEL_ADMIN = 'admin';
    public const CHANNEL_CLI = 'cli';

    public const STOREFRONT_CHANNELS = [self::CHANNEL_WEB, self::CHANNEL_REST, self::CHANNEL_SOAP, self::CHANNEL_GRAPHQL];

    protected function _construct()
    {
        $this->_init(self::TABLE, 'attempt_id');
    }

    public function insert(array $row): int
    {
        $connection = $this->getConnection();
        $connection->insert($this->getMainTable(), $row);
        return (int) $connection->lastInsertId($this->getMainTable());
    }

    public function updateById(int $attemptId, array $row): void
    {
        $this->getConnection()->update($this->getMainTable(), $row, ['attempt_id = ?' => $attemptId]);
    }

    /**
     * Storefront rows only: admin and CLI orders are not attempts.
     *
     * @param array<string, scalar|array> $filters column => value, or column => [values] for IN
     */
    public function count(array $filters, int $since, ?string $distinct = null): int
    {
        $connection = $this->getConnection();
        $column = $distinct === null ? '*' : 'DISTINCT ' . $connection->quoteIdentifier($distinct);
        $select = $connection->select()
            ->from($this->getMainTable(), [new Expression('COUNT(' . $column . ')')])
            ->where('created_at >= ?', gmdate('Y-m-d H:i:s', $since))
            ->where('channel IN (?)', self::STOREFRONT_CHANNELS);
        foreach ($filters as $field => $value) {
            $select->where($connection->quoteIdentifier($field) . (is_array($value) ? ' IN (?)' : ' = ?'), $value);
        }

        return (int) $connection->fetchOne($select);
    }

    public function deleteOlderThan(int $timestamp): int
    {
        return $this->getConnection()->delete(
            $this->getMainTable(),
            ['created_at < ?' => gmdate('Y-m-d H:i:s', $timestamp)]
        );
    }
}
