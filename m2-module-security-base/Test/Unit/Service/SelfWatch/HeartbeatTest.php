<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service\SelfWatch;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\FlagManager;
use Magento\Framework\UrlInterface;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Service\Alert\HttpPoster;
use SamJUK\SecurityBase\Service\Alert\WebhookAlertHandler;
use SamJUK\SecurityBase\Service\SelfWatch\Heartbeat;

class HeartbeatTest extends TestCase
{
    public function testMasterSwitchStopsPostsButKeepsTheLocalTimestamp(): void
    {
        $config = $this->createStub(Config::class);
        $config->method('isEnabled')->willReturn(false, true);
        $config->method('isHeartbeatEnabled')->willReturn(true);
        $config->method('getWebhookUrl')->willReturn('https://example.test/hook');
        $flags = $this->createMock(FlagManager::class);
        $flags->expects(self::exactly(2))->method('saveFlag')->with(Heartbeat::FLAG, self::isType('int'));
        $poster = $this->createMock(HttpPoster::class);
        $poster->expects(self::once())->method('post')->with('https://example.test/hook')->willReturn(204);
        $heartbeat = $this->getMockBuilder(Heartbeat::class)->onlyMethods(['payload'])->setConstructorArgs([
            $config, $flags, $this->createStub(ResourceConnection::class), $poster,
            $this->createStub(WebhookAlertHandler::class), $this->createStub(UrlInterface::class),
        ])->getMock();
        self::assertFalse($heartbeat->beat());
        self::assertTrue($heartbeat->beat());
    }
}
