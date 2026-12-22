<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Test\Unit;

use Magento\Framework\App\Config\ScopeConfigInterface;
use SamJUK\SecurityBase\Model\Config as BaseConfig;
use SamJUK\SecurityBase\Test\Unit\Fake\NoJitter;
use SamJUK\SecurityRatelimit\Model\Config;

trait ConfigStub
{
    private function config(array $values = []): Config
    {
        $values += [
            'samjuk_security_ratelimit/general/enabled' => '1',
            'samjuk_security_ratelimit/general/mode' => 'log',
            'samjuk_security_ratelimit/general/block_areas' => 'frontend',
            'samjuk_security_ratelimit/general/window_seconds' => '60',
            'samjuk_security_ratelimit/general/budget' => '5',
            'samjuk_security_ratelimit/costs/default_cost' => '1',
            'samjuk_security_ratelimit/costs/cost_map' => "Customer/Account/CreatePost=1\ncatalogsearch/result=5\nrest/v1/guest-carts=2\ncustomer/section/load=0\ngraphql=3",
        ];
        $scope = $this->createMock(ScopeConfigInterface::class);
        $scope->method('getValue')->willReturnCallback(fn ($path) => $values[$path] ?? null);
        $scope->method('isSetFlag')->willReturnCallback(fn ($path) => (bool) ($values[$path] ?? false));
        $base = $this->createMock(BaseConfig::class);
        $base->method('getInstallSecret')->willReturn('install-secret');
        return new Config($scope, new NoJitter(), $base);
    }
}
