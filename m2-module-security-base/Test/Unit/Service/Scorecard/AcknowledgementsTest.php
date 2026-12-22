<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service\Scorecard;

use Magento\Framework\FlagManager;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Service\Scorecard\Acknowledgements;

class AcknowledgementsTest extends TestCase
{
    public function testAcknowledgementLapsesWhenFindingChanges(): void
    {
        $stored = null;
        $flagManager = $this->createMock(FlagManager::class);
        $flagManager->method('saveFlag')->willReturnCallback(function ($code, $data) use (&$stored) {
            $stored = $data;
            return true;
        });
        $flagManager->method('getFlagData')->willReturnCallback(function () use (&$stored) {
            return $stored;
        });
        $acknowledgements = new Acknowledgements($flagManager);

        $finding = ['id' => 'stale_admins', 'status' => 'warning', 'message' => '1 account: olduser.'];
        $this->assertFalse($acknowledgements->isAcknowledged($finding));

        $acknowledgements->acknowledge($finding, 'admin');
        $this->assertTrue($acknowledgements->isAcknowledged($finding));
        $this->assertSame('admin', $acknowledgements->get('stale_admins')['user']);

        $changed = ['message' => '2 accounts: olduser, other.'] + $finding;
        $this->assertFalse($acknowledgements->isAcknowledged($changed));
    }
}
