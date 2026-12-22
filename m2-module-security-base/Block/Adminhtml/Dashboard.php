<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Block\Adminhtml;

use Magento\Backend\Block\Template;
use Magento\Backend\Block\Template\Context;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Select;
use SamJUK\SecurityBase\Model\Severity;

class Dashboard extends Template
{
    private const EVENTS_TABLE = 'samjuk_security_events';
    private const TREND_DAYS = 14;

    private array $memo = [];

    public function __construct(
        Context $context,
        private readonly ResourceConnection $resourceConnection,
        array $data = []
    ) {
        parent::__construct($context, $data);
    }

    /**
     * @return array<string, int>
     */
    public function getRecentEventsBySeverity(): array
    {
        return $this->memo[__FUNCTION__] ??= array_merge(
            array_fill_keys(Severity::getAll(), 0),
            array_map('intval', $this->getConnection()->fetchPairs(
                $this->eventsSelect(['severity', 'count' => new \Zend_Db_Expr('COUNT(*)')])
                    ->where('created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)')
                    ->group('severity')
            ))
        );
    }

    /**
     * @return array<string, int>
     */
    public function getEventsByModule(): array
    {
        return $this->memo[__FUNCTION__] ??= array_map('intval', $this->getConnection()->fetchPairs(
            $this->eventsSelect(['module', 'count' => new \Zend_Db_Expr('COUNT(*)')])
                ->where('created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)')
                ->group('module')
                ->order('count DESC')
        ));
    }

    public function getWeeklyEventsCount(): int
    {
        return array_sum($this->getEventsByModule());
    }

    public function getActiveBlocklistCount(): int
    {
        $connection = $this->getConnection();
        $select = $connection->select()
            ->from($this->resourceConnection->getTableName('samjuk_security_blocklist'), ['COUNT(*)'])
            ->where('is_active = ?', 1)
            ->where('expires_at IS NULL OR expires_at > NOW()');

        return (int) $connection->fetchOne($select);
    }

    /**
     * @return array<array<string, mixed>>
     */
    public function getRecentCriticalEvents(int $limit = 5): array
    {
        return $this->getConnection()->fetchAll(
            $this->eventsSelect(['event_id', 'event_type', 'message', 'created_at'])
                ->where('severity = ?', Severity::CRITICAL)
                ->order('created_at DESC')
                ->limit($limit)
        );
    }

    public function getSeverityColor(string $severity): string
    {
        return Severity::getColour($severity);
    }

    public function getEventsUrl(): string
    {
        return $this->getUrl('samjuk_security/events/index');
    }

    public function getEventUrl(int $eventId): string
    {
        return $this->getUrl('samjuk_security/events/view', ['event_id' => $eventId]);
    }

    public function getBlocklistUrl(): string
    {
        return $this->getUrl('samjuk_security/blocklist/index');
    }

    public function getChartDataJson(): string
    {
        $trend = $this->getEventsTrend();
        $hourly = $this->getHourlyDistribution();

        $datasets = [];
        foreach (Severity::getAll() as $severity) {
            $datasets[] = [
                'label' => ucfirst(strtolower($severity)),
                'colour' => Severity::getColour($severity),
                'data' => array_column(array_values($trend), $severity),
            ];
        }

        return json_encode([
            'trend' => ['labels' => array_keys($trend), 'datasets' => $datasets],
            'hourly' => [
                'labels' => array_map(fn ($h) => sprintf('%02d:00', $h), array_keys($hourly)),
                'data' => array_values($hourly),
            ],
        ], JSON_THROW_ON_ERROR | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
    }

    /**
     * @return array<string, array<string, int>>
     */
    public function getEventsTrend(): array
    {
        if (isset($this->memo[__FUNCTION__])) {
            return $this->memo[__FUNCTION__];
        }
        $rows = $this->getConnection()->fetchAll(
            $this->eventsSelect([
                'date' => new \Zend_Db_Expr('DATE(created_at)'),
                'severity',
                'count' => new \Zend_Db_Expr('COUNT(*)'),
            ])
                ->where('created_at >= DATE_SUB(CURDATE(), INTERVAL ? DAY)', self::TREND_DAYS - 1)
                ->group(['DATE(created_at)', 'severity'])
        );

        $trend = [];
        for ($i = self::TREND_DAYS - 1; $i >= 0; $i--) {
            $trend[date('Y-m-d', strtotime("-{$i} days"))] = array_fill_keys(Severity::getAll(), 0);
        }

        foreach ($rows as $row) {
            if (isset($trend[$row['date']][$row['severity']])) {
                $trend[$row['date']][$row['severity']] = (int) $row['count'];
            }
        }

        return $this->memo[__FUNCTION__] = $trend;
    }

    /**
     * @return array<int, int>
     */
    public function getHourlyDistribution(): array
    {
        if (isset($this->memo[__FUNCTION__])) {
            return $this->memo[__FUNCTION__];
        }
        $hours = array_fill(0, 24, 0);
        $rows = $this->getConnection()->fetchPairs(
            $this->eventsSelect(['hour' => new \Zend_Db_Expr('HOUR(created_at)'), 'count' => new \Zend_Db_Expr('COUNT(*)')])
                ->where('created_at >= DATE_SUB(NOW(), INTERVAL 24 HOUR)')
                ->group('HOUR(created_at)')
        );
        foreach ($rows as $hour => $count) {
            $hours[(int) $hour] = (int) $count;
        }

        return $this->memo[__FUNCTION__] = $hours;
    }

    /**
     * @return array<string, int>
     */
    public function getTopEventTypes(int $limit = 10): array
    {
        return array_map('intval', $this->getConnection()->fetchPairs(
            $this->eventsSelect(['event_type', 'count' => new \Zend_Db_Expr('COUNT(*)')])
                ->where('created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)')
                ->group('event_type')
                ->order('count DESC')
                ->limit($limit)
        ));
    }

    private function eventsSelect(array $columns): Select
    {
        return $this->getConnection()->select()
            ->from($this->resourceConnection->getTableName(self::EVENTS_TABLE), $columns);
    }

    private function getConnection(): AdapterInterface
    {
        return $this->resourceConnection->getConnection();
    }
}
