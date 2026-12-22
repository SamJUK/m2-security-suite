<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Test\Unit\Service;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\Serialize\Serializer\Json;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityAccount\Model\AttemptRecord;
use SamJUK\SecurityAccount\Model\Config;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt;
use SamJUK\SecurityAccount\Service\AdminNetworks;
use SamJUK\SecurityAccount\Service\EventLogger;
use SamJUK\SecurityAccount\Service\GeoCountry;
use SamJUK\SecurityAccount\Service\Identity;

class AdminNetworksTest extends TestCase
{
    public function testFrequentLoginsDoNotKeepOldNetworksForever(): void
    {
        $config = $this->createMock(Config::class);
        $config->method('getAdminNewIpMode')->willReturn('log');
        $attempts = $this->createMock(Attempt::class);
        $attempts->method('adminSuccessIps')->willReturnCallback(
            static fn (int $id, int $since) => $since <= 0 ? ['203.0.113.1', '198.51.100.2'] : ['198.51.100.2']
        );
        $cache = $this->createMock(CacheInterface::class);
        $stored = false;
        $cache->method('load')->willReturnCallback(static function () use (&$stored) {
            return $stored;
        });
        $cache->method('save')->willReturnCallback(static function ($data) use (&$stored) {
            $stored = $data;
            return true;
        });
        $events = $this->createMock(EventLogger::class);
        $events->expects($this->once())->method('log')->with('MEDIUM', 'account.admin.new_ip');
        $networks = new AdminNetworks($config, $attempts, $cache, new Json(), $this->createMock(GeoCountry::class), $events);
        foreach ([29.5, 30, 30.5, 31] as $day) {
            $ip = $day === 31 ? '203.0.113.1' : '198.51.100.2';
            $networks->check(new AttemptRecord(
                'admin', 'login', 'success', 'hash', 'ops', null, 7,
                $ip, Identity::ipPrefix($ip), null, 'web', (int) ($day * 86400)
            ));
        }
    }
}
