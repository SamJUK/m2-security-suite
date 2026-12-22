<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Service;

use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityCsp\Model\Config;
use SamJUK\SecurityCsp\Model\ResourceModel\PageBaseline;
use SamJUK\SecurityCsp\Model\ResourceModel\Script;

/**
 * Approval is the PCI DSS 6.4.3 "authorised, with a written justification" step. It is always a
 * named person's action and is logged.
 */
class Inventory
{
    public const EVENT_APPROVED = 'csp.inventory.approved';

    public const CSV_COLUMNS = [
        'route', 'type', 'host', 'path_or_hash', 'preview', 'source', 'status',
        'justification', 'approved_by', 'approved_at', 'first_seen', 'last_seen',
    ];

    public function __construct(
        private readonly Script $scripts,
        private readonly PageBaseline $baseline,
        private readonly SecurityEventService $events
    ) {
    }

    public function approveScript(int $scriptId, string $justification, string $user): bool
    {
        $justification = $this->requireJustification($justification);
        $row = $this->scripts->approve($scriptId, $justification, $user);
        if ($row === null) {
            return false;
        }
        $this->baseline->approveItem($row['route'], $row['item_key'], $justification, $user);
        $this->logApproval($user, $row['route'], $row['kind'], (string) ($row['src_host'] . $row['src_path'] ?: $row['inline_hash']), $justification);
        return true;
    }

    public function approveBaseline(int $baselineId, string $justification, string $user): bool
    {
        $justification = $this->requireJustification($justification);
        $row = $this->baseline->approve($baselineId, $justification, $user);
        if ($row === null) {
            return false;
        }
        $this->logApproval($user, $row['route'], $row['kind'], $row['item'], $justification);
        return true;
    }

    /**
     * @return array<int, array<string, string>> rows keyed by CSV_COLUMNS
     */
    public function exportRows(): array
    {
        $rows = [];
        foreach ($this->scripts->getList(100000, true) as $row) {
            $rows[] = array_combine(self::CSV_COLUMNS, [
                $row['route'],
                $row['kind'] === 'inline' ? 'inline script' : 'external script',
                (string) $row['src_host'],
                $row['kind'] === 'inline' ? (string) $row['inline_hash'] : (string) $row['src_path'],
                (string) $row['preview'],
                $row['source'],
                $row['status'],
                (string) $row['justification'],
                (string) $row['approved_by'],
                (string) $row['approved_at'],
                $row['first_seen'],
                $row['last_seen'],
            ]);
        }
        return $rows;
    }

    /**
     * @param resource $handle
     */
    public function writeCsv($handle): int
    {
        fputcsv($handle, self::CSV_COLUMNS, escape: '');
        $rows = $this->exportRows();
        foreach ($rows as $row) {
            fputcsv($handle, array_map([self::class, 'csvSafe'], $row), escape: '');
        }
        return count($rows);
    }

    /**
     * Spreadsheet formula injection: a value starting with = + - @ is prefixed with a quote.
     */
    public static function csvSafe(string $value): string
    {
        return $value !== '' && in_array($value[0], ['=', '+', '-', '@', "\t", "\r"], true) ? "'" . $value : $value;
    }

    private function requireJustification(string $justification): string
    {
        $justification = trim($justification);
        if ($justification === '') {
            throw new \InvalidArgumentException('A justification is required to approve an item.');
        }
        return mb_substr($justification, 0, 2000);
    }

    private function logApproval(string $user, string $route, string $kind, string $item, string $justification): void
    {
        $this->events->info(
            self::EVENT_APPROVED,
            Config::MODULE,
            sprintf('"%s" approved %s %s on %s', $user, $kind, $item, $route),
            'csp_page_item',
            $route . ' ' . $kind,
            ['route' => $route, 'kind' => $kind, 'item' => $item, 'justification' => $justification, 'approved_by' => $user]
        );
    }
}
