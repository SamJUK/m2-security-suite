<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Test\Unit\Service;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityAudit\Service\Canonical;

class CanonicalTest extends TestCase
{
    public function testEncodingIgnoresKeyOrderAndScalarType(): void
    {
        $this->assertSame(
            Canonical::encode(['b' => 1, 'a' => true, 'c' => ['y' => null, 'x' => 2]]),
            Canonical::encode(['a' => '1', 'c' => ['x' => '2', 'y' => null], 'b' => '1'])
        );
    }

    public function testEncodingSeesListOrderAndNullVersusEmpty(): void
    {
        $this->assertNotSame(Canonical::encode(['r' => ['a', 'b']]), Canonical::encode(['r' => ['b', 'a']]));
        $this->assertNotSame(Canonical::encode(['v' => null]), Canonical::encode(['v' => '']));
    }

    public function testDiffReportsChangedKeysOnly(): void
    {
        $diff = Canonical::diff(
            ['email' => 'a@example.com', 'name' => 'Same', 'is_active' => 1],
            ['email' => 'evil@example.com', 'name' => 'Same', 'is_active' => '1', 'rp_token' => 'hmac:x']
        );

        $this->assertSame([
            'email' => ['before' => 'a@example.com', 'after' => 'evil@example.com'],
            'rp_token' => ['before' => null, 'after' => 'hmac:x'],
        ], $diff);
    }

    public function testDiffListsReportAddedAndRemovedMembers(): void
    {
        $diff = Canonical::diff(
            ['resources' => ['Magento_Backend::dashboard', 'Magento_Sales::sales']],
            ['resources' => ['Magento_Backend::all', 'Magento_Backend::dashboard']]
        );

        $this->assertSame(['resources' => [
            'added' => ['Magento_Backend::all'],
            'removed' => ['Magento_Sales::sales'],
        ]], $diff);
    }

    public function testDiffRecursesIntoNestedMaps(): void
    {
        $diff = Canonical::diff(
            ['tokens' => ['5' => ['revoked' => '1', 'token' => 'hmac:a']]],
            ['tokens' => ['5' => ['revoked' => '0', 'token' => 'hmac:a']]]
        );

        $this->assertSame(['tokens' => ['5' => ['revoked' => ['before' => '1', 'after' => '0']]]], $diff);
    }

    public function testAddedAndRemovedEntitiesDiffAgainstNothing(): void
    {
        $this->assertSame(['name' => ['before' => null, 'after' => 'x']], Canonical::diff(null, ['name' => 'x']));
        $this->assertSame(['name' => ['before' => 'x', 'after' => null]], Canonical::diff(['name' => 'x'], null));
    }
}
