<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model\ResourceModel;

use Magento\Framework\Model\ResourceModel\Db\AbstractDb;

class AlertQueue extends AbstractDb
{
    public const STATUS_PENDING = 'pending';
    public const STATUS_SENDING = 'sending';
    public const STATUS_SENT = 'sent';
    public const STATUS_FAILED = 'failed';
    public const STATUS_CANCELLED = 'cancelled';

    private const LEASE_SECONDS = 600;

    protected function _construct(): void
    {
        $this->_init('samjuk_security_alert_queue', 'queue_id');
    }

    public function enqueue(?int $eventId, string $channel, array $payload): int
    {
        $connection = $this->getConnection();
        $connection->insert($this->getMainTable(), [
            'event_id' => $eventId,
            'channel' => $channel,
            'payload' => json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE),
            'status' => self::STATUS_PENDING,
            'next_attempt_at' => gmdate('Y-m-d H:i:s'),
        ]);
        return (int) $connection->lastInsertId($this->getMainTable());
    }

    /**
     * Rows due now: pending, or sending with an expired lease (the sender died).
     *
     * @return int[]
     */
    public function getDueIds(int $limit): array
    {
        $connection = $this->getConnection();
        return array_map('intval', $connection->fetchCol(
            $connection->select()
                ->from($this->getMainTable(), ['queue_id'])
                ->where('status IN (?)', [self::STATUS_PENDING, self::STATUS_SENDING])
                ->where('next_attempt_at <= ?', gmdate('Y-m-d H:i:s'))
                ->order('queue_id ASC')
                ->limit($limit)
        ));
    }

    /**
     * Take a lease on a due row. Returns the row, or null when another sender got there first.
     */
    public function claim(int $queueId): ?array
    {
        $connection = $this->getConnection();
        $now = gmdate('Y-m-d H:i:s');
        $claimed = $connection->update(
            $this->getMainTable(),
            [
                'status' => self::STATUS_SENDING,
                'attempts' => new \Magento\Framework\DB\Sql\Expression('attempts + 1'),
                'next_attempt_at' => gmdate('Y-m-d H:i:s', time() + self::LEASE_SECONDS),
            ],
            [
                'queue_id = ?' => $queueId,
                'status IN (?)' => [self::STATUS_PENDING, self::STATUS_SENDING],
                'next_attempt_at <= ?' => $now,
            ]
        );
        if ($claimed !== 1) {
            return null;
        }

        return $connection->fetchRow(
            $connection->select()->from($this->getMainTable())->where('queue_id = ?', $queueId)
        ) ?: null;
    }

    public function markCancelled(int $queueId): void
    {
        $this->getConnection()->update(
            $this->getMainTable(),
            ['status' => self::STATUS_CANCELLED, 'last_error' => 'Channel disabled'],
            ['queue_id = ?' => $queueId]
        );
    }

    public function markSent(int $queueId): void
    {
        $this->getConnection()->update(
            $this->getMainTable(),
            ['status' => self::STATUS_SENT, 'sent_at' => gmdate('Y-m-d H:i:s'), 'last_error' => null],
            ['queue_id = ?' => $queueId]
        );
    }

    public function markRetry(int $queueId, int $delaySeconds, string $error): void
    {
        $this->getConnection()->update(
            $this->getMainTable(),
            [
                'status' => self::STATUS_PENDING,
                'next_attempt_at' => gmdate('Y-m-d H:i:s', time() + $delaySeconds),
                'last_error' => mb_substr($error, 0, 1000),
            ],
            ['queue_id = ?' => $queueId]
        );
    }

    public function markFailed(int $queueId, string $error): void
    {
        $this->getConnection()->update(
            $this->getMainTable(),
            ['status' => self::STATUS_FAILED, 'last_error' => mb_substr($error, 0, 1000)],
            ['queue_id = ?' => $queueId]
        );
    }

    /**
     * @return array<string, array<string, int>> channel => status => count
     */
    public function countByChannelAndStatus(): array
    {
        $connection = $this->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()
                ->from($this->getMainTable(), ['channel', 'status', 'total' => 'COUNT(*)'])
                ->group(['channel', 'status'])
        );

        $counts = [];
        foreach ($rows as $row) {
            $counts[$row['channel']][$row['status']] = (int) $row['total'];
        }
        return $counts;
    }

    public function getLastSentAt(string $channel): ?string
    {
        $connection = $this->getConnection();
        $value = $connection->fetchOne(
            $connection->select()
                ->from($this->getMainTable(), ['MAX(sent_at)'])
                ->where('channel = ?', $channel)
        );
        return $value ?: null;
    }

    public function countFailedSince(string $channel, string $since): int
    {
        $connection = $this->getConnection();
        return (int) $connection->fetchOne(
            $connection->select()
                ->from($this->getMainTable(), ['COUNT(*)'])
                ->where('channel = ?', $channel)
                ->where('status = ?', self::STATUS_FAILED)
                ->where('created_at >= ?', $since)
        );
    }

    public function purgeFinishedBefore(string $before): int
    {
        return $this->getConnection()->delete($this->getMainTable(), [
            'status IN (?)' => [self::STATUS_SENT, self::STATUS_FAILED, self::STATUS_CANCELLED],
            'created_at < ?' => $before,
        ]);
    }
}
