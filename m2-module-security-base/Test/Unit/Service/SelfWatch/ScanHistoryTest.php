<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service\SelfWatch;

use Magento\Framework\FlagManager;
use PHPUnit\Framework\TestCase;
use Psr\Log\NullLogger;
use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;

class ScanHistoryTest extends TestCase
{
    public function testFailuresPreserveLastSuccessAndDoNotStoreExceptionText(): void
    {
        $store = [];
        $flags = $this->createMock(FlagManager::class);
        $flags->method('getFlagData')->willReturnCallback(static function ($key) use (&$store) {
            return $store[$key] ?? null;
        });
        $flags->method('saveFlag')->willReturnCallback(static function ($key, $data) use (&$store) {
            $store[$key] = $data;
            return true;
        });
        $history = new ScanHistory($flags, new NullLogger());
        self::assertSame('waiting', $history->read('audit')['status']);
        $history->run('audit', static fn () => []);
        $success = $history->read('audit');
        self::assertSame('complete', $success['status']);
        self::assertIsInt($success['last_success']);
        $exception = new \RuntimeException('private fixture');
        try {
            $history->run('audit', static fn () => throw $exception);
            self::fail('Missing exception');
        } catch (\RuntimeException $e) {
            self::assertSame($exception, $e);
        }
        self::assertSame(['status' => 'failed', 'last_success' => $success['last_success']], $history->read('audit'));
        self::assertStringNotContainsString('private fixture', json_encode($store));
    }
}
