<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Test\Unit\Service;

use Magento\Framework\Exception\LocalizedException;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityIntegrity\Service\DriftAcknowledger;
use SamJUK\SecurityIntegrity\Service\DriftStore;
use SamJUK\SecurityIntegrity\Service\EventLogger;
use SamJUK\SecurityIntegrity\Service\Manifest;
use SamJUK\SecurityIntegrity\Service\Tripwire;

class DriftAcknowledgerTest extends TestCase
{
    public function testPackageAcknowledgementIsLimitedToTheReviewedFinding(): void
    {
        $drifts = $this->createMock(DriftStore::class);
        $drifts->method('get')->willReturn([
            'status' => 'open', 'source' => 'package', 'kind' => 'version', 'path' => 'vendor/example/module',
        ]);
        $drifts->expects($this->once())->method('acknowledgeOpen')
            ->with('package', 'vendor/example/module', 'admin', 'Reviewed', 17)->willReturn(1);
        $service = new DriftAcknowledger(
            $drifts,
            $this->createMock(Manifest::class),
            $this->createMock(Tripwire::class),
            $this->createMock(EventLogger::class)
        );
        $this->assertSame(1, $service->acknowledge(17, 'Reviewed', 'admin'));
    }

    public function testModeMustMatchTheReviewedChangeOrTheBaseline(): void
    {
        $drifts = $this->createMock(DriftStore::class);
        $manifest = $this->createMock(Manifest::class);
        $baseline = ['hash' => 'a', 'mode' => '0644', 'size' => 3];
        $reviewed = ['mode' => '0640'] + $baseline;
        $drifts->method('get')->willReturn([
            'status' => 'open', 'source' => 'manifest', 'kind' => 'changed', 'path' => 'file',
            'after_hash' => 'a', 'detail' => ['before' => $baseline, 'after' => $reviewed],
        ]);
        $manifest->method('entryFor')->willReturnOnConsecutiveCalls($reviewed, ['mode' => '0600'] + $baseline);
        $manifest->method('baselineEntry')->willReturn($baseline);
        $manifest->expects($this->once())->method('rebaselinePath')->with('file', $reviewed);
        $drifts->method('acknowledgeOpen')->willReturn(1);
        $service = new DriftAcknowledger($drifts, $manifest, $this->createMock(Tripwire::class), $this->createMock(EventLogger::class));
        $this->assertSame(1, $service->acknowledge(1, 'Reviewed', 'admin'));
        $this->expectException(LocalizedException::class);
        $service->acknowledge(2, 'Changed again', 'admin');
    }
}
