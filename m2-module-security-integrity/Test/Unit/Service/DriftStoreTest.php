<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Test\Unit\Service;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Select;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityIntegrity\Service\DriftStore;

class DriftStoreTest extends TestCase
{
    public function testManifestDedupeUsesLatestStateAcrossKinds(): void
    {
        $db = $this->createMock(AdapterInterface::class);
        $resource = $this->createMock(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($db);
        $resource->method('getTableName')->willReturn(DriftStore::TABLE);
        $select = $this->createMock(Select::class);
        foreach (['from', 'order', 'limit'] as $method) {
            $select->method($method)->willReturnSelf();
        }
        $kind = null;
        $select->method('where')->willReturnCallback(function ($condition, $value) use (&$kind, $select) {
            if ($condition === 'kind = ?') {
                $kind = $value;
            }
            return $select;
        });
        $db->method('select')->willReturn($select);
        $rows = [['kind' => 'changed', 'after_hash' => 'a', 'detail' => '{"after":{"mode":"0640"}}']];
        $db->method('fetchRow')->willReturnCallback(function () use (&$rows, &$kind) {
            foreach (array_reverse($rows) as $row) {
                if ($kind === null || $kind === $row['kind']) {
                    return $row;
                }
            }
            return false;
        });
        $store = new DriftStore($resource);
        $this->assertTrue($store->exists('manifest', 'file', 'changed', 'a', false, '0640'));
        $this->assertFalse($store->exists('manifest', 'file', 'changed', 'a', false, '0600'));
        $rows[] = ['kind' => 'removed', 'after_hash' => null, 'detail' => '{"after":null}'];
        $this->assertTrue($store->exists('manifest', 'file', 'removed', null));
        $this->assertFalse($store->exists('manifest', 'file', 'changed', 'a', false, '0640'));
        $rows[] = $rows[0];
        $this->assertTrue($store->exists('manifest', 'file', 'changed', 'a', false, '0640'));
        $this->assertFalse($store->exists('manifest', 'file', 'removed', null));
    }
}
