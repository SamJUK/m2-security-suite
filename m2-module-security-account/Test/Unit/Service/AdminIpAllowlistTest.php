<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Test\Unit\Service;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityAccount\Service\AdminIpAllowlist;

class AdminIpAllowlistTest extends TestCase
{
    #[DataProvider('decisions')]
    public function testDecide(string $mode, ?string $ip, array $list, bool $baseAllowed, string $expected): void
    {
        $this->assertSame($expected, AdminIpAllowlist::decide($mode, $ip, $list, $baseAllowed));
    }

    public static function decisions(): array
    {
        $list = ['203.0.113.0/24', '2001:db8::/32'];
        return [
            'empty list is inert in block mode' => ['block', '198.51.100.1', [], false, 'allow'],
            'off never refuses' => ['off', '198.51.100.1', $list, false, 'allow'],
            'listed range' => ['block', '203.0.113.200', $list, false, 'allow'],
            'listed ipv6 range' => ['block', '2001:db8:5::1', $list, false, 'allow'],
            'base admin ip or allowlist entry' => ['block', '198.51.100.1', $list, true, 'allow'],
            'outside the list in block' => ['block', '198.51.100.1', $list, false, 'deny'],
            'outside the list in log' => ['log', '198.51.100.1', $list, false, 'log'],
            'private address gets no exemption' => ['block', '10.0.0.5', $list, false, 'deny'],
            'unresolved client' => ['block', '0.0.0.0', $list, false, 'deny'],
            'no ip at all' => ['block', null, $list, true, 'deny'],
        ];
    }

    public function testRefusalUsesCoreWrongPasswordText(): void
    {
        $this->assertSame(
            'The account sign-in was incorrect or your account is disabled temporarily. Please wait and try again later.',
            AdminIpAllowlist::CORE_MESSAGE
        );
    }
}
