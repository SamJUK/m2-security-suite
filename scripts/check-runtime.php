<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\MutableScopeConfig;
use Magento\Framework\App\Request\Http;
use Magento\Framework\App\State;
use Magento\Framework\ObjectManager\ConfigLoaderInterface;
use Magento\GraphQl\Controller\GraphQl;
use SamJUK\SecurityRatelimit\Model\Config;
use SamJUK\SecurityRatelimit\Service\RateLimiter;
use SamJUK\SecurityRatelimit\Service\RedisConnector;

if (PHP_SAPI !== 'cli' || $argv !== [$argv[0], '--disposable-store']) {
    exit(1);
}
require getcwd() . '/app/bootstrap.php';

$objects = Bootstrap::create(BP, $_SERVER)->getObjectManager();
$objects->get(State::class)->setAreaCode('graphql');
$objects->configure($objects->get(ConfigLoaderInterface::class)->load('graphql'));
$request = $objects->get(Http::class);
$request->setMethod('GET');
$request->setParam('query', '{ storeConfig { store_code } }');
$request->getHeaders()->addHeaderLine('Content-Type', 'application/json');
$response = $objects->get(GraphQl::class)->dispatch($request);
$data = json_decode($response->getContent(), true, flags: JSON_THROW_ON_ERROR);
if ($response->getStatusCode() !== 200 || empty($data['data']['storeConfig']['store_code']) || isset($data['errors'])) {
    throw new RuntimeException('Magento GraphQL store configuration request failed');
}

$scope = $objects->create(MutableScopeConfig::class);
foreach (['server' => '127.0.0.1', 'port' => 6379, 'database' => 0] as $field => $value) {
    $scope->setValue('samjuk_security_ratelimit/backend/' . $field, $value);
}
$config = $objects->create(Config::class, ['scopeConfig' => $scope]);
$connector = $objects->create(RedisConnector::class, ['config' => $config]);
$limiter = $objects->create(RateLimiter::class, ['connector' => $connector]);
$key = 'fixture-' . bin2hex(random_bytes(16));
$first = $limiter->charge($key, 1, 2, 60);
$second = $limiter->charge($key, 2, 2, 60);
if (!$first || !$second || $first['ratio'] !== 0.5 || $second['ratio'] <= 1) {
    throw new RuntimeException('Redis did not preserve the budget between requests');
}
if (!$limiter->once($key, 30) || $limiter->once($key, 30)) {
    throw new RuntimeException('Redis sampling did not apply once per key');
}
