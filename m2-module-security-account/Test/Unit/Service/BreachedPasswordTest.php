<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Test\Unit\Service;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\HTTP\Client\Curl;
use Magento\Framework\HTTP\Client\CurlFactory;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityAccount\Model\Config;
use SamJUK\SecurityAccount\Service\AlertThrottle;
use SamJUK\SecurityAccount\Service\BreachedPassword;
use SamJUK\SecurityAccount\Service\EventLogger;
use SamJUK\SecurityAccount\Service\Guard;
use SamJUK\SecurityBase\Test\Unit\Fake\NoJitter;

class BreachedPasswordTest extends TestCase
{
    private string $range;
    private array $requested = [];
    private array $headers = [];
    private array $events = [];

    protected function setUp(): void
    {
        $this->range = (string) file_get_contents(__DIR__ . '/../Fixture/hibp-range-5BAA6.txt');
    }

    public function testFixtureListsPasswordAndIgnoresPadding(): void
    {
        $this->assertTrue(BreachedPassword::isListed($this->range, '1E4C9B93F3F0682250B6CF8331B7EE68FD8'));
        $this->assertTrue(BreachedPassword::isListed($this->range, '1e4c9b93f3f0682250b6cf8331b7ee68fd8'));
        $this->assertFalse(BreachedPassword::isListed($this->range, '0000000000000000000000000000000000A'));
        $this->assertFalse(BreachedPassword::isListed($this->range, 'FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF'));
    }

    public function testOnlyTheFiveCharacterPrefixIsSentAndTheRangeIsCached(): void
    {
        $service = $this->service('log');

        $this->assertTrue($service->lookup('password'));
        $this->assertTrue($service->lookup('password'));

        $this->assertSame(['https://api.pwnedpasswords.com/range/5BAA6'], $this->requested);
        $this->assertSame('true', $this->headers['Add-Padding']);
    }

    public function testBlockModeRefusesABreachedNewPasswordAndReportsWithoutThePassword(): void
    {
        $this->assertTrue($this->service('block')->checkNewPassword('register', 'password', null, 'rest'));
        $this->assertSame('account.password.breached', $this->events[0]['type']);
        $this->assertSame(['context', 'kind', 'user_id', 'channel', 'mode'], array_keys($this->events[0]['data']));
        $serialised = strtoupper(json_encode($this->events));
        $this->assertStringNotContainsString('5BAA6', $serialised);
        $this->assertStringNotContainsString('1E4C9B93F3F0682250B6CF8331B7EE68FD8', $serialised);
    }

    public function testLogModeNeverRefuses(): void
    {
        $this->assertFalse($this->service('log')->checkNewPassword('change', 'password', 7, 'web'));
        $this->assertCount(1, $this->events);
    }

    public function testOffModeMakesNoRequest(): void
    {
        $service = $this->service('off');

        $this->assertFalse($service->checkNewPassword('register', 'password', null, 'web'));
        $service->checkLogin('customer', 7, 'password', 'web');

        $this->assertSame([], $this->requested);
    }

    public function testLoginIsCheckedOncePerAccountPerDay(): void
    {
        $service = $this->service('log');

        $service->checkLogin('customer', 7, 'password', 'web');
        $service->checkLogin('customer', 7, 'password', 'web');

        $this->assertCount(1, $this->events);
    }

    public function testLookupFailureFailsOpen(): void
    {
        $this->assertFalse($this->service('block', 503)->checkNewPassword('register', 'password', null, 'web'));
        $this->assertNull($this->service('block', 503)->lookup('password'));
    }

    public function testThrottleFailureDoesNotInterruptLogin(): void
    {
        $throttle = $this->createMock(AlertThrottle::class);
        $throttle->expects($this->once())->method('isClaimed')->willThrowException(new \RuntimeException('cache down'));
        $this->service('log', throttle: $throttle)->checkLogin('customer', 7, 'password', 'web');
        $this->assertSame([], $this->requested);
    }

    private function service(string $mode, int $status = 200, ?AlertThrottle $throttle = null): BreachedPassword
    {
        $this->requested = [];
        $this->headers = [];
        $this->events = [];

        $scope = $this->createMock(ScopeConfigInterface::class);
        $scope->method('getValue')->willReturnCallback(
            fn (string $path) => $path === 'samjuk_security_account/breached_password/mode' ? $mode : null
        );

        $client = $this->createMock(Curl::class);
        $client->method('addHeader')->willReturnCallback(function (string $name, string $value) {
            $this->headers[$name] = $value;
        });
        $client->method('get')->willReturnCallback(function (string $url) {
            $this->requested[] = $url;
        });
        $client->method('getStatus')->willReturn($status);
        $client->method('getBody')->willReturn($status === 200 ? $this->range : '');
        $factory = $this->createMock(CurlFactory::class);
        $factory->method('create')->willReturn($client);

        $store = [];
        $cache = $this->createMock(CacheInterface::class);
        $cache->method('load')->willReturnCallback(function (string $key) use (&$store) {
            return $store[$key] ?? false;
        });
        $cache->method('save')->willReturnCallback(function ($value, string $key) use (&$store) {
            $store[$key] = $value;
            return true;
        });

        $events = $this->createMock(EventLogger::class);
        $events->method('log')->willReturnCallback(
            function (string $severity, string $type, string $message, ?string $entityType = null, ?string $entityId = null, array $data = []) {
                $this->events[] = ['type' => $type, 'message' => $message, 'data' => $data];
            }
        );

        return new BreachedPassword(
            new Config($scope, new NoJitter()),
            $factory,
            $cache,
            $throttle ?? new AlertThrottle($cache),
            $events,
            new Guard($this->createMock(LoggerInterface::class))
        );
    }
}
