<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Test\Unit\Service;

use Magento\Quote\Api\GuestCartManagementInterface;
use Magento\Quote\Api\GuestPaymentInformationManagementInterface;
use Magento\Webapi\Controller\Rest\Router\Route;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityWebapi\Model\Config;
use SamJUK\SecurityWebapi\Service\EventLogger;
use SamJUK\SecurityWebapi\Service\GuestCartOrderGuard;

class GuestCartOrderGuardTest extends TestCase
{
    public function testOffDoesNothing(): void
    {
        $events = $this->createMock(EventLogger::class);
        $events->expects($this->never())->method('medium');

        $this->assertFalse($this->guard('off', $events)->check($this->ghostRoute(), 'PUT', '/V1/guest-carts/a/order'));
    }

    public function testLogRecordsMediumEventAndAllows(): void
    {
        $events = $this->createMock(EventLogger::class);
        $events->expects($this->once())->method('medium')->with('webapi.guest_cart_order.hit');

        $this->assertFalse($this->guard('log', $events)->check($this->ghostRoute(), 'PUT', '/V1/guest-carts/a/order'));
    }

    public function testBlockHidesRoute(): void
    {
        $events = $this->createMock(EventLogger::class);
        $events->expects($this->once())->method('medium');

        $this->assertTrue($this->guard('block', $events)->check($this->ghostRoute(), 'PUT', '/V1/guest-carts/a/order'));
    }

    public function testCaptchaCoveredCheckoutRouteIsUntouched(): void
    {
        $route = new Route('/V1/guest-carts/:cartId/payment-information');
        $route->setServiceClass(GuestPaymentInformationManagementInterface::class);
        $route->setServiceMethod('savePaymentInformationAndPlaceOrder');
        $events = $this->createMock(EventLogger::class);
        $events->expects($this->never())->method('medium');

        $this->assertFalse($this->guard('block', $events)->check($route, 'POST', '/V1/guest-carts/a/payment-information'));
    }

    private function ghostRoute(): Route
    {
        $route = new Route('/V1/guest-carts/:cartId/order');
        $route->setServiceClass(GuestCartManagementInterface::class);
        $route->setServiceMethod('placeOrder');
        return $route;
    }

    private function guard(string $mode, EventLogger $events): GuestCartOrderGuard
    {
        $config = $this->createMock(Config::class);
        $config->method('getGuestCartOrderMode')->willReturn($mode);
        return new GuestCartOrderGuard($config, $events);
    }
}
