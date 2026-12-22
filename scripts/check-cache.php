<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

use Magento\Framework\App\Bootstrap;
use Magento\Framework\Cache\Frontend\Adapter\SymfonyAdapterProvider;
use Magento\Framework\Cache\Frontend\Adapter\SymfonyAdapters\RedisTagAdapter;
use Symfony\Component\Cache\Adapter\RedisAdapter;

if (PHP_SAPI !== 'cli' || $argc !== 3 || $argv[1] !== '--disposable-store'
    || !in_array($argv[2], ['predis', 'phpredis'], true)
) {
    exit(1);
}
if (extension_loaded('redis') !== ($argv[2] === 'phpredis')) {
    throw new RuntimeException('The PHP Redis extension state does not match the requested driver');
}

require getcwd() . '/app/bootstrap.php';

$objects = Bootstrap::create(BP, $_SERVER)->getObjectManager();
$provider = $objects->get(SymfonyAdapterProvider::class);
$prefix = 'test' . bin2hex(random_bytes(8));
$options = ['server' => '127.0.0.1', 'port' => 6379, 'database' => 0, 'persistent' => false];
$pool = $provider->createAdapter('redis', $options, $prefix, 60);
$tags = $provider->createTagAdapter('redis', $pool, $prefix);
if (!$pool instanceof RedisAdapter || !$tags instanceof RedisTagAdapter) {
    throw new RuntimeException('Magento fell back to another cache adapter');
}

// Symfony exposes the pool but has no public accessor for its connection.
$connection = new ReflectionProperty(RedisAdapter::class, 'redis');
$expected = $argv[2] === 'predis' ? \Predis\ClientInterface::class : \Redis::class;
$writerClient = $connection->getValue($pool);
if (!$writerClient instanceof $expected) {
    throw new RuntimeException('Unexpected writer client ' . get_debug_type($writerClient));
}

$id = $prefix . 'item';
$tag = $prefix . 'tag';
try {
    $item = $pool->getItem($id);
    if ($item->isHit() || !$pool->save($item->set(['value' => 123]))) {
        throw new RuntimeException('Unexpected existing item or failed cache write');
    }
    $reader = $objects->create(SymfonyAdapterProvider::class)->createAdapter('redis', $options, $prefix, 60);
    if (!$reader instanceof RedisAdapter) {
        throw new RuntimeException('Reader fell back to another cache adapter');
    }
    $readerClient = $connection->getValue($reader);
    if (!$readerClient instanceof $expected || $readerClient === $writerClient) {
        throw new RuntimeException('Expected a separate reader using ' . $expected);
    }
    if ($reader->getItem($id)->get() !== ['value' => 123]) {
        throw new RuntimeException('Second connection did not read the saved item');
    }
    $tags->onSave($id, [$tag]);
    if ($tags->getIdsMatchingTags([$tag]) !== [$id] || $tags->getIdsMatchingTags([$tag . 'other']) !== []) {
        throw new RuntimeException('Incorrect Redis tag membership');
    }
    $tags->onRemove($id);
    if ($tags->getIdsMatchingTags([$tag]) !== [] || !$pool->deleteItem($id) || $reader->getItem($id)->isHit()) {
        throw new RuntimeException('Cache item or tag survived deletion');
    }
} finally {
    $tags->onRemove($id);
    $pool->deleteItem($id);
}
