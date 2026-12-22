<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Test\Unit;

use Magento\Framework\App\Config\ScopeConfigInterface;
use SamJUK\SecurityBase\Test\Unit\Fake\NoJitter;
use SamJUK\SecurityCsp\Model\Config;

trait ConfigStub
{
    private function config(array $values = []): Config
    {
        $values += [
            'samjuk_security_csp/general/payment_paths' => "checkout\nonepage\nhyva-checkout",
            'samjuk_security_csp/ingest/enabled' => '1',
            'samjuk_security_csp/ingest/new_origin_days' => '30',
            'samjuk_security_csp/ingest/alerts_per_hour' => '30',
        ];
        $scope = $this->createMock(ScopeConfigInterface::class);
        $scope->method('getValue')->willReturnCallback(fn ($path) => $values[$path] ?? null);
        $scope->method('isSetFlag')->willReturnCallback(fn ($path) => (bool) ($values[$path] ?? false));
        return new Config($scope, new NoJitter());
    }
}
