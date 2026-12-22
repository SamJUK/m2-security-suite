<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Model\ResourceModel;

use Magento\Framework\Model\ResourceModel\Db\AbstractDb;
use SamJUK\SecurityBase\Model\Text;
use SamJUK\SecurityCsp\Service\PageParser;

class PageBaseline extends AbstractDb
{
    public const TABLE = 'samjuk_security_csp_page_baseline';
    public const STATUS_NEW = 'new';
    public const STATUS_APPROVED = 'approved';
    public const STATUS_REMOVED = 'removed';
    public const DIRECT_APPROVAL_KINDS = [PageParser::KIND_HEADER, PageParser::KIND_HANDLER];

    protected function _construct()
    {
        $this->_init(self::TABLE, 'baseline_id');
    }

    /**
     * @return array<string, array> keyed by kind|item_key
     */
    public function getForRoute(string $route): array
    {
        $connection = $this->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()->from($this->getMainTable())->where('route = ?', $route)
        );
        $out = [];
        foreach ($rows as $row) {
            $out[$row['kind'] . '|' . $row['item_key']] = $row;
        }
        return $out;
    }

    public function insertItem(string $route, array $item): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $this->getConnection()->insert($this->getMainTable(), [
            'route' => $route,
            'kind' => $item['kind'],
            'item_key' => $item['item_key'],
            'item' => Text::fit($item['item'], 500),
            'value_hash' => $item['value_hash'],
            'preview' => Text::fit($item['preview'], 2000),
            'status' => self::STATUS_NEW,
            'first_seen' => $now,
            'last_seen' => $now,
        ]);
    }

    public function updateItem(int $baselineId, array $data): void
    {
        $data['last_seen'] = gmdate('Y-m-d H:i:s');
        if (isset($data['preview'])) {
            $data['preview'] = Text::fit($data['preview'], 2000);
        }
        if (($data['status'] ?? null) === self::STATUS_NEW) {
            $data['approved_by'] = null;
            $data['approved_at'] = null;
        }
        $this->getConnection()->update($this->getMainTable(), $data, ['baseline_id = ?' => $baselineId]);
    }

    /**
     * @param int[] $baselineIds
     */
    public function markRemoved(array $baselineIds): void
    {
        if ($baselineIds) {
            $this->getConnection()->update(
                $this->getMainTable(),
                ['status' => self::STATUS_REMOVED],
                ['baseline_id IN (?)' => $baselineIds]
            );
        }
    }

    public function approve(int $baselineId, string $justification, string $user): ?array
    {
        return $this->approveWhere(['baseline_id = ?' => $baselineId], self::DIRECT_APPROVAL_KINDS, $justification, $user);
    }

    public function approveItem(string $route, string $itemKey, string $justification, string $user): void
    {
        $this->approveWhere(
            ['route = ?' => $route, 'item_key = ?' => $itemKey],
            [PageParser::KIND_SCRIPT, PageParser::KIND_INLINE],
            $justification,
            $user
        );
    }

    public function getList(array $kinds = [], int $limit = 500): array
    {
        $connection = $this->getConnection();
        $select = $connection->select()->from($this->getMainTable())
            ->order(new \Zend_Db_Expr("status = 'new' DESC"))
            ->order(['route', 'kind', 'item'])
            ->limit($limit);
        if ($kinds) {
            $select->where('kind IN (?)', $kinds);
        }
        return $connection->fetchAll($select);
    }

    public function purgeRemoved(int $days): int
    {
        return $this->getConnection()->delete($this->getMainTable(), [
            'status = ?' => self::STATUS_REMOVED,
            'last_seen < ?' => gmdate('Y-m-d H:i:s', time() - $days * 86400),
        ]);
    }

    private function approveWhere(array $where, array $kinds, string $justification, string $user): ?array
    {
        $connection = $this->getConnection();
        $select = $connection->select()->from($this->getMainTable());
        foreach ($where as $condition => $value) {
            $select->where($condition, $value);
        }
        $row = $connection->fetchRow($select);
        if (!$row || $row['status'] === self::STATUS_REMOVED || !in_array($row['kind'], $kinds, true)) {
            return null;
        }
        $connection->update($this->getMainTable(), [
            'status' => self::STATUS_APPROVED,
            'justification' => $justification,
            'approved_by' => Text::fit($user, 100),
            'approved_at' => gmdate('Y-m-d H:i:s'),
        ], ['baseline_id = ?' => (int) $row['baseline_id']]);
        return $row;
    }
}
