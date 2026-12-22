<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Test\Unit\Service;

use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Select;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityCsp\Model\ResourceModel\PageBaseline;
use SamJUK\SecurityCsp\Model\ResourceModel\Script;

class ScriptInventoryTest extends TestCase
{
    public function testBaselineIdsCanOnlyApproveHeadersAndHandlers(): void
    {
        $baseline = $this->getMockBuilder(PageBaseline::class)->disableOriginalConstructor()
            ->onlyMethods(['getConnection', 'getMainTable'])->getMock();
        $db = $this->createMock(AdapterInterface::class);
        $baseline->method('getConnection')->willReturn($db);
        $baseline->method('getMainTable')->willReturn(PageBaseline::TABLE);
        $select = $this->createStub(Select::class);
        $select->method('from')->willReturnSelf();
        $select->method('where')->willReturnSelf();
        $db->method('select')->willReturn($select);
        $approved = [];
        $db->method('update')->willReturnCallback(function ($table, $data, $where) use (&$approved) {
            $approved[] = $where['baseline_id = ?'];
            return 1;
        });

        $rows = [];
        foreach (['header', 'handler', 'script', 'inline'] as $id => $kind) {
            $rows[] = ['baseline_id' => $id + 1, 'status' => 'new', 'kind' => $kind];
        }
        $db->method('fetchRow')->willReturn(...$rows, ...array_slice($rows, 2));
        self::assertSame($rows[0], $baseline->approve(1, 'Reviewed', 'admin'));
        self::assertSame($rows[1], $baseline->approve(2, 'Reviewed', 'admin'));
        self::assertNull($baseline->approve(3, 'Reviewed', 'admin'));
        self::assertNull($baseline->approve(4, 'Reviewed', 'admin'));
        self::assertSame([1, 2], $approved);

        $baseline->approveItem('/checkout/', 'script-key', 'Reviewed', 'admin');
        $baseline->approveItem('/checkout/', 'inline-key', 'Reviewed', 'admin');
        self::assertSame([1, 2, 3, 4], $approved);
    }

    public function testReportReopensOnlyRemovedScripts(): void
    {
        $scripts = $this->getMockBuilder(Script::class)->disableOriginalConstructor()
            ->onlyMethods(['getConnection', 'getMainTable'])->getMock();
        $db = $this->createMock(AdapterInterface::class);
        $scripts->method('getConnection')->willReturn($db);
        $scripts->method('getMainTable')->willReturn(Script::TABLE);
        $key = Script::itemKey('script', 'example.test/app.js');
        $db->expects($this->once())->method('insertOnDuplicate')->with(
            Script::TABLE,
            $this->callback(fn ($row) => $row['status'] === 'new' && $row['item_key'] === $key),
            ['last_seen']
        );
        $db->expects($this->once())->method('update')->with(
            Script::TABLE,
            $this->callback(fn ($row) => $row['status'] === 'new' && $row['source'] === 'report' && $row['approved_by'] === null),
            ['route = ?' => '/checkout/', 'item_key = ?' => $key, 'status = ?' => 'removed']
        );
        $scripts->recordFromReport('/checkout/', 'example.test', '/app.js');
    }
}
