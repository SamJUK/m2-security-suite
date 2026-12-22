<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Model\ResourceModel;

use Magento\Framework\DB\Adapter\DuplicateException;
use Magento\Framework\Model\ResourceModel\Db\AbstractDb;
use SamJUK\SecurityBase\Model\Text;

class Origin extends AbstractDb
{
    public const TABLE = 'samjuk_security_csp_origin';
    public const REPORT_TABLE = 'samjuk_security_csp_report';
    public const STATUS_NEW = 'new';
    public const STATUS_ACKNOWLEDGED = 'acknowledged';

    protected function _construct()
    {
        $this->_init(self::TABLE, 'origin_id');
    }

    public function findByKey(string $originKey): ?array
    {
        $connection = $this->getConnection();
        $row = $connection->fetchRow(
            $connection->select()->from($this->getMainTable())->where('origin_key = ?', $originKey)
        );
        return $row ?: null;
    }

    /**
     * @return int|null null when another request inserted the same origin first
     */
    public function insertOrigin(array $origin): ?int
    {
        try {
            $this->getConnection()->insert($this->getMainTable(), $this->originColumns($origin) + [
                'origin_key' => $origin['origin_key'],
                'directive' => $origin['directive'],
                'blocked_host' => Text::fit($origin['blocked_host'], 255),
                'report_count' => 1,
                'first_seen' => gmdate('Y-m-d H:i:s'),
                'last_seen' => gmdate('Y-m-d H:i:s'),
            ]);
        } catch (DuplicateException) {
            return null;
        }
        return (int) $this->getConnection()->lastInsertId($this->getMainTable());
    }

    /**
     * Counts the report. A re-armed origin (quiet longer than the window) also gets fresh samples
     * and returns to "new".
     */
    public function touch(int $originId, array $origin, bool $rearm): void
    {
        $connection = $this->getConnection();
        $data = [
            'report_count' => new \Zend_Db_Expr('report_count + 1'),
            'last_seen' => gmdate('Y-m-d H:i:s'),
        ];
        if ($origin['is_payment']) {
            $data['is_payment_route'] = 1;
        }
        if ($rearm) {
            $data = $this->originColumns($origin) + $data + ['status' => self::STATUS_NEW, 'acknowledged_by' => null, 'acknowledged_at' => null];
        }
        $connection->update($this->getMainTable(), $data, ['origin_id = ?' => $originId]);
    }

    public function markAlerted(int $originId, array $origin): void
    {
        $this->getConnection()->update(
            $this->getMainTable(),
            $this->originColumns($origin) + ['alerted_at' => gmdate('Y-m-d H:i:s')],
            ['origin_id = ?' => $originId]
        );
    }

    public function addSample(int $originId, array $origin): void
    {
        $this->getConnection()->insert($this->getTable(self::REPORT_TABLE), [
            'origin_id' => $originId,
            'document_uri' => Text::fit($origin['document_uri'], 500),
            'blocked_uri' => Text::fit($origin['blocked_uri'], 500),
            'source_file' => Text::fit($origin['source_file'], 500),
            'line_number' => $origin['line'],
            'script_sample' => Text::fit($origin['sample'], 255),
            'disposition' => $origin['disposition'] !== '' ? $origin['disposition'] : null,
        ]);
    }

    public function acknowledge(int $originId, string $user): ?array
    {
        $connection = $this->getConnection();
        $row = $connection->fetchRow(
            $connection->select()->from($this->getMainTable())->where('origin_id = ?', $originId)
        );
        if (!$row) {
            return null;
        }
        $connection->update($this->getMainTable(), [
            'status' => self::STATUS_ACKNOWLEDGED,
            'acknowledged_by' => Text::fit($user, 100),
            'acknowledged_at' => gmdate('Y-m-d H:i:s'),
        ], ['origin_id = ?' => $originId]);
        return $row;
    }

    /**
     * Unacknowledged first, then most recent.
     */
    public function getList(int $limit = 200): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()
                ->from($this->getMainTable())
                ->order(new \Zend_Db_Expr("status = 'new' DESC"))
                ->order('last_seen DESC')
                ->limit($limit)
        );
    }

    public function getSamples(int $originId, int $limit = 5): array
    {
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()
                ->from($this->getTable(self::REPORT_TABLE))
                ->where('origin_id = ?', $originId)
                ->order('report_id DESC')
                ->limit($limit)
        );
    }

    /**
     * @return array{reports: int, origins: int}
     */
    public function purge(int $reportDays, int $originDays): array
    {
        $connection = $this->getConnection();
        return [
            'reports' => $connection->delete(
                $this->getTable(self::REPORT_TABLE),
                ['created_at < ?' => gmdate('Y-m-d H:i:s', time() - $reportDays * 86400)]
            ),
            'origins' => $connection->delete(
                $this->getMainTable(),
                ['last_seen < ?' => gmdate('Y-m-d H:i:s', time() - $originDays * 86400)]
            ),
        ];
    }

    private function originColumns(array $origin): array
    {
        return [
            'severity' => $origin['severity'],
            'is_payment_route' => $origin['is_payment'] ? 1 : 0,
            'signature_hits' => $origin['signature_hits'] ? Text::fit(implode(', ', $origin['signature_hits']), 255) : null,
            'sample_document_uri' => Text::fit($origin['document_uri'], 500),
            'sample_blocked_uri' => Text::fit($origin['blocked_uri'], 500),
            'sample_source_file' => $origin['source_file'] !== '' ? Text::fit($origin['source_file'], 500) : null,
            'sample_script' => $origin['sample'] !== '' ? Text::fit($origin['sample'], 255) : null,
        ];
    }
}
