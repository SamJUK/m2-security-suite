<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model\ResourceModel;

use Magento\Framework\DB\Select;
use Magento\Framework\Model\AbstractModel;
use Magento\Framework\Model\ResourceModel\Db\AbstractDb;
use SamJUK\SecurityBase\Model\EventHasher;
use SamJUK\SecurityBase\Model\Severity;

class SecurityEvent extends AbstractDb
{
    public const TABLE_NAME = 'samjuk_security_events';
    public const PRIMARY_KEY = 'event_id';
    public const DELETE_BATCH_SIZE = 1000;

    protected function _construct(): void
    {
        $this->_init(self::TABLE_NAME, self::PRIMARY_KEY);
    }

    public const CHAIN_TABLE = 'samjuk_security_event_chain';
    private const CHAIN_ID = 1;

    private ?int $pendingHead = null;

    /**
     * Runs inside save()'s transaction. The chain head row is locked FOR UPDATE, which queues
     * concurrent writers on one record lock until commit. (Locking the newest event row with
     * ORDER BY ... DESC FOR UPDATE takes gap locks and deadlocks under concurrent inserts.)
     */
    protected function _beforeSave(AbstractModel $object)
    {
        if (!$object->getId()) {
            $row = EventHasher::normalise($object->getData());
            $row['created_at'] = $row['created_at'] ?? gmdate('Y-m-d H:i:s');
            $row['prev_hash'] = $this->lockChainHead();
            $row['event_hash'] = EventHasher::hash($row['prev_hash'], $row);
            $object->addData($row);
            $this->pendingHead = spl_object_id($object);
        }

        return parent::_beforeSave($object);
    }

    protected function _afterSave(AbstractModel $object)
    {
        if ($this->pendingHead === spl_object_id($object)) {
            $this->pendingHead = null;
            $this->getConnection()->update(
                $this->getTable(self::CHAIN_TABLE),
                ['last_event_id' => (int) $object->getId(), 'last_hash' => $object->getData('event_hash')],
                ['chain_id = ?' => self::CHAIN_ID]
            );
        }
        return parent::_afterSave($object);
    }

    /**
     * @return array{last_event_id: int, last_hash: ?string}|null
     */
    public function getChainHead(): ?array
    {
        $connection = $this->getConnection();
        $row = $connection->fetchRow(
            $connection->select()
                ->from($this->getTable(self::CHAIN_TABLE), ['last_event_id', 'last_hash'])
                ->where('chain_id = ?', self::CHAIN_ID)
        );
        return $row ? ['last_event_id' => (int) $row['last_event_id'], 'last_hash' => $row['last_hash'] ?: null] : null;
    }

    public function initialiseChainHead(): void
    {
        $connection = $this->getConnection();
        $latest = $connection->fetchRow(
            $connection->select()
                ->from($this->getMainTable(), [self::PRIMARY_KEY, 'event_hash'])
                ->order(self::PRIMARY_KEY . ' DESC')
                ->limit(1)
        ) ?: [];

        $connection->insertOnDuplicate(
            $this->getTable(self::CHAIN_TABLE),
            [
                'chain_id' => self::CHAIN_ID,
                'last_event_id' => (int) ($latest[self::PRIMARY_KEY] ?? 0),
                'last_hash' => $latest['event_hash'] ?? null,
            ],
            ['last_event_id', 'last_hash']
        );
    }

    private function lockChainHead(): ?string
    {
        $connection = $this->getConnection();
        $select = $connection->select()
            ->from($this->getTable(self::CHAIN_TABLE), ['last_hash'])
            ->where('chain_id = ?', self::CHAIN_ID)
            ->forUpdate(true);

        $row = $connection->fetchRow($select);
        if ($row === false) {
            $this->initialiseChainHead();
            $row = $connection->fetchRow($select);
        }

        return ($row['last_hash'] ?? null) ?: null;
    }

    public function getLatestEventId(): int
    {
        $connection = $this->getConnection();
        return (int) $connection->fetchOne(
            $connection->select()->from($this->getMainTable(), ['MAX(' . self::PRIMARY_KEY . ')'])
        );
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function fetchChainBatch(int $afterId, int $limit): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()
                ->from($this->getMainTable(), array_merge(
                    [self::PRIMARY_KEY, 'prev_hash', 'event_hash'],
                    EventHasher::FIELDS
                ))
                ->where(self::PRIMARY_KEY . ' > ?', $afterId)
                ->order(self::PRIMARY_KEY . ' ASC')
                ->limit($limit)
        );
    }

    public function idOfNthNewest(int $n): int
    {
        $connection = $this->getConnection();
        return (int) $connection->fetchOne(
            $connection->select()
                ->from($this->getMainTable(), [self::PRIMARY_KEY])
                ->order(self::PRIMARY_KEY . ' DESC')
                ->limit(1, max(0, $n - 1))
        );
    }

    public function countExpiredEvents(string $severity, int $retentionDays): int
    {
        return $this->count($this->expiredEvents($retentionDays)->where('severity = ?', $severity));
    }

    public function deleteExpiredEvents(string $severity, int $retentionDays): int
    {
        return $this->deleteInBatches($this->expiredEvents($retentionDays)->where('severity = ?', $severity));
    }

    public function countExpiredUnknownSeverityEvents(int $retentionDays): int
    {
        return $this->count($this->expiredEvents($retentionDays)->where('severity NOT IN (?)', Severity::getAll()));
    }

    public function deleteExpiredUnknownSeverityEvents(int $retentionDays): int
    {
        return $this->deleteInBatches(
            $this->expiredEvents($retentionDays)->where('severity NOT IN (?)', Severity::getAll())
        );
    }

    private function expiredEvents(int $retentionDays): Select
    {
        if ($retentionDays < 1) {
            throw new \InvalidArgumentException('Retention must be at least 1 day.');
        }

        return $this->getConnection()->select()
            ->from($this->getMainTable(), [self::PRIMARY_KEY])
            ->where('created_at < ?', gmdate('Y-m-d H:i:s', time() - $retentionDays * 86400));
    }

    private function count(Select $select): int
    {
        $select->reset(Select::COLUMNS)->columns(['COUNT(*)']);
        return (int) $this->getConnection()->fetchOne($select);
    }

    private function deleteInBatches(Select $select): int
    {
        $connection = $this->getConnection();
        $select->order(self::PRIMARY_KEY)->limit(self::DELETE_BATCH_SIZE);
        $deleted = 0;

        do {
            $ids = $connection->fetchCol($select);
            if ($ids) {
                $deleted += $connection->delete($this->getMainTable(), [self::PRIMARY_KEY . ' IN (?)' => $ids]);
            }
        } while (count($ids) === self::DELETE_BATCH_SIZE);

        return $deleted;
    }
}
