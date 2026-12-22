<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Test\Unit\Service;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityCsp\Model\ResourceModel\PageBaseline;
use SamJUK\SecurityCsp\Model\ResourceModel\Script;
use SamJUK\SecurityCsp\Service\Inventory;

final class InventoryCsvTest extends TestCase
{
    public function testRoundTripWithQuotesNewlinesAndSpreadsheetPrefix(): void
    {
        $preview = "a, b\\\"c\nd";
        $date = '2026-01-01 12:00:00';
        $scripts = $this->createMock(Script::class);
        $scripts->method('getList')->willReturn([[
            'route' => 'checkout', 'kind' => 'inline', 'inline_hash' => 'hash',
            'src_host' => null, 'preview' => $preview, 'source' => 'scan',
            'status' => 'approved', 'justification' => '=example', 'approved_by' => 'admin',
            'approved_at' => $date, 'first_seen' => $date, 'last_seen' => $date,
        ]]);
        $inventory = new Inventory(
            $scripts,
            $this->createMock(PageBaseline::class),
            $this->createMock(SecurityEventService::class)
        );
        $handle = fopen('php://temp', 'w+');
        try {
            self::assertSame(1, $inventory->writeCsv($handle));
            rewind($handle);
            self::assertSame(Inventory::CSV_COLUMNS, fgetcsv($handle, escape: ''));
            self::assertSame([
                'checkout', 'inline script', '', 'hash', $preview, 'scan', 'approved',
                "'=example", 'admin', $date, $date, $date,
            ], fgetcsv($handle, escape: ''));
            self::assertFalse(fgetcsv($handle, escape: ''));
        } finally {
            fclose($handle);
        }
    }
}
