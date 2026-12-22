<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Service;

use Magento\Quote\Api\GuestCartManagementInterface;
use Magento\Webapi\Controller\Rest\Router\Route;
use SamJUK\SecurityWebapi\Model\Config;

/**
 * PUT /V1/guest-carts/:cartId/order places an order without payment details and outside
 * reCAPTCHA, which only covers savePaymentInformationAndPlaceOrder and GraphQL placeOrder.
 */
class GuestCartOrderGuard
{
    public function __construct(
        private readonly Config $config,
        private readonly EventLogger $events
    ) {
    }

    /**
     * @return bool true when the request must be answered as an unknown route
     */
    public function check(Route $route, string $method, string $path): bool
    {
        if ($route->getServiceClass() !== GuestCartManagementInterface::class
            || $route->getServiceMethod() !== 'placeOrder'
        ) {
            return false;
        }

        $mode = $this->config->getGuestCartOrderMode();
        if ($mode === Config::MODE_OFF) {
            return false;
        }

        $this->events->medium(
            'webapi.guest_cart_order.hit',
            sprintf('Guest cart order route called: %s %s', $method, mb_substr($path, 0, 200)),
            ['mode' => $mode, 'method' => $method, 'path' => mb_substr($path, 0, 500)]
        );

        return $mode === Config::MODE_BLOCK;
    }
}
