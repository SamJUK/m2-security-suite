<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Test\Unit\Provider;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Select;
use Magento\Framework\Encryption\EncryptorInterface;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityAudit\Model\Config;
use SamJUK\SecurityAudit\Provider\ConfigProvider;
use SamJUK\SecurityAudit\Service\SecretHasher;
use SamJUK\SecurityBase\Model\Config as BaseConfig;

final class ConfigSnapshotTest extends TestCase
{
    private array $rows = [];
    private ConfigProvider $provider;

    protected function setUp(): void
    {
        $config = $this->createStub(BaseConfig::class);
        $config->method('getInstallSecret')->willReturn('fixture');
        $encryptor = $this->createStub(EncryptorInterface::class);
        $encryptor->method('decrypt')->willReturnCallback(static fn ($value) => match ($value) {
            '0:3:first', '0:3:second' => 'same setting',
            '0:3:changed' => 'different setting',
            '0:3:empty' => '',
            default => throw new \RuntimeException('Unreadable fixture'),
        });
        $select = $this->createStub(Select::class);
        foreach (['from', 'where', 'order'] as $method) {
            $select->method($method)->willReturnSelf();
        }
        $adapter = $this->createStub(AdapterInterface::class);
        $adapter->method('select')->willReturn($select);
        $adapter->method('fetchAll')->willReturnCallback(fn () => $this->rows);
        $resource = $this->createStub(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($adapter);
        $this->provider = new ConfigProvider(
            $resource,
            new SecretHasher($config, $encryptor),
            $this->createStub(Config::class),
            ['payment/%']
        );
    }

    public function testEquivalentResavesAreStableAndUnreadableValuesRemainDistinguishable(): void
    {
        $first = $this->value('title', '0:3:first');
        self::assertStringStartsWith('hmac:', $first);
        self::assertSame($first, $this->value('title', '0:3:second'));
        self::assertNotSame($first, $this->value('title', '0:3:changed'));
        $empty = $this->value('title', '0:3:empty');
        $broken = $this->value('title', '0:3:broken');
        self::assertStringStartsWith('hmac-raw:', $empty);
        self::assertStringStartsWith('hmac-raw:', $broken);
        self::assertNotSame($empty, $broken);
        self::assertStringNotContainsString('broken', $broken);
    }

    public function testSnapshotKeepsPublicValuesAndDistinguishesMissingFromEmpty(): void
    {
        self::assertSame('0', $this->value('active', '0'));
        self::assertSame('Card', $this->value('title', 'Card'));
        self::assertNull($this->value('password', null));
        self::assertSame('', $this->value('password', ''));
        foreach (['api_key', 'accessKey', 'client_secret', 'password', 'signature', 'token'] as $field) {
            $masked = $this->value($field, 'private fixture');
            self::assertStringStartsWith('hmac:', $masked);
            self::assertStringNotContainsString('private fixture', $masked);
        }
        self::assertSame([], iterator_to_array($this->provider->snapshot(['bad', 'default|0|other/section'])));
    }

    private function value(string $field, ?string $value): ?string
    {
        $path = 'payment/example/' . $field;
        $this->rows = [
            ['scope' => 'default', 'scope_id' => 0, 'path' => $path, 'value' => $value],
            ['scope' => 'stores', 'scope_id' => 1, 'path' => $path, 'value' => 'unrelated'],
        ];
        $id = 'default|0|' . $path;
        $rows = iterator_to_array($this->provider->snapshot([$id]));
        self::assertSame([$id], array_keys($rows));
        return $rows[$id]['value'];
    }
}
