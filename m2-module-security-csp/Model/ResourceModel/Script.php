<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Model\ResourceModel;

use Magento\Framework\Model\ResourceModel\Db\AbstractDb;
use SamJUK\SecurityBase\Model\Text;

/**
 * The PCI DSS 6.4.3 inventory: script and inline items of the page baseline, plus scripts that
 * CSP reports say were blocked on a payment route.
 */
class Script extends AbstractDb
{
    public const TABLE = 'samjuk_security_csp_script';
    public const SOURCE_SCAN = 'scan';
    public const SOURCE_REPORT = 'report';

    protected function _construct()
    {
        $this->_init(self::TABLE, 'script_id');
    }

    public static function itemKey(string $kind, string $item): string
    {
        return hash('sha256', $kind . '|' . $item);
    }

    /**
     * Inserts as "new", or refreshes last_seen and the hashes. A status passed in overrides; null
     * keeps what the row has.
     */
    public function record(string $route, array $item, string $source, ?string $status): void
    {
        $now = gmdate('Y-m-d H:i:s');
        $row = [
            'route' => $route,
            'item_key' => $item['item_key'],
            'kind' => $item['kind'],
            'src_host' => $item['host'] !== '' ? Text::fit($item['host'], 255) : null,
            'src_path' => $item['path'] !== '' ? Text::fit($item['path'], 500) : null,
            'src_hash' => $item['kind'] === 'script' ? $item['value_hash'] : null,
            'inline_hash' => $item['kind'] === 'inline' ? $item['value_hash'] : null,
            'preview' => Text::fit($item['preview'], 500),
            'source' => $source,
            'status' => $status ?? PageBaseline::STATUS_NEW,
            'first_seen' => $now,
            'last_seen' => $now,
        ];
        $update = ['last_seen', 'src_hash', 'inline_hash', 'preview', 'source'];
        if ($status !== null) {
            $update[] = 'status';
            if ($status === PageBaseline::STATUS_NEW) {
                $row['approved_by'] = null;
                $row['approved_at'] = null;
                $row['justification'] = null;
                $update[] = 'justification';
                $update[] = 'approved_by';
                $update[] = 'approved_at';
            }
        }
        $this->getConnection()->insertOnDuplicate($this->getMainTable(), $row, $update);
    }

    public function recordFromReport(string $route, string $host, string $path): void
    {
        $item = $host . $path;
        $now = gmdate('Y-m-d H:i:s');
        $row = [
            'route' => $route,
            'item_key' => self::itemKey('script', $item),
            'kind' => 'script',
            'src_host' => Text::fit($host, 255),
            'src_path' => $path !== '' ? Text::fit($path, 500) : null,
            'src_hash' => hash('sha256', $item),
            'preview' => Text::fit('Blocked by CSP: ' . $item, 500),
            'source' => self::SOURCE_REPORT,
            'status' => PageBaseline::STATUS_NEW,
            'first_seen' => $now,
            'last_seen' => $now,
        ];
        $connection = $this->getConnection();
        $connection->insertOnDuplicate($this->getMainTable(), $row, ['last_seen']);
        unset($row['first_seen']);
        $connection->update(
            $this->getMainTable(),
            $row + ['approved_by' => null, 'approved_at' => null, 'justification' => null],
            ['route = ?' => $route, 'item_key = ?' => $row['item_key'], 'status = ?' => PageBaseline::STATUS_REMOVED]
        );
    }

    public function markRemoved(string $route, array $itemKeys): void
    {
        if ($itemKeys) {
            $this->getConnection()->update(
                $this->getMainTable(),
                ['status' => PageBaseline::STATUS_REMOVED],
                ['route = ?' => $route, 'item_key IN (?)' => $itemKeys, 'source = ?' => self::SOURCE_SCAN]
            );
        }
    }

    public function approve(int $scriptId, string $justification, string $user): ?array
    {
        $connection = $this->getConnection();
        $row = $connection->fetchRow(
            $connection->select()->from($this->getMainTable())->where('script_id = ?', $scriptId)
        );
        if (!$row || $row['status'] === PageBaseline::STATUS_REMOVED) {
            return null;
        }
        $connection->update($this->getMainTable(), [
            'status' => PageBaseline::STATUS_APPROVED,
            'justification' => $justification,
            'approved_by' => Text::fit($user, 100),
            'approved_at' => gmdate('Y-m-d H:i:s'),
        ], ['script_id = ?' => $scriptId]);
        return $row;
    }

    /**
     * Unapproved first for the admin; the export is ordered by route and script for reading.
     */
    public function getList(int $limit = 1000, bool $forExport = false): array
    {
        $connection = $this->getConnection();
        $select = $connection->select()->from($this->getMainTable())->limit($limit);
        if (!$forExport) {
            $select->order(new \Zend_Db_Expr("status = 'new' DESC"));
        }
        $select->order(['route', 'kind DESC', 'src_host', 'src_path', 'inline_hash']);
        return $connection->fetchAll($select);
    }

    public function purgeRemoved(int $days): int
    {
        return $this->getConnection()->delete($this->getMainTable(), [
            'status = ?' => PageBaseline::STATUS_REMOVED,
            'last_seen < ?' => gmdate('Y-m-d H:i:s', time() - $days * 86400),
        ]);
    }
}
