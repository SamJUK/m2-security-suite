<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Test\Unit\Cron;

use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use SamJUK\SecurityCsp\Cron\PageScan;
use SamJUK\SecurityCsp\Service\PageScanner;
use SamJUK\SecurityCsp\Test\Unit\ConfigStub;

class PageScanTest extends TestCase
{
    use ConfigStub;

    public function testScheduledCartCreationRequiresOptIn(): void
    {
        $defaults = simplexml_load_file(dirname(__DIR__, 3) . '/etc/config.xml');
        $enabled = (string) $defaults->default->samjuk_security_csp->page_scan->enabled;
        $this->assertSame('0', $enabled);
        $scanner = $this->createMock(PageScanner::class);
        $scanner->expects($this->once())->method('scan')->willReturn([]);
        $history = new ScanHistory($this->createMock(\Magento\Framework\FlagManager::class), new NullLogger());
        foreach ([$enabled, '1'] as $flag) {
            $config = $this->config(['samjuk_security_csp/page_scan/enabled' => $flag]);
            (new PageScan($config, $scanner, new NullLogger(), $history))->execute();
        }
    }
}
