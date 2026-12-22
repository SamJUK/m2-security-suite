<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Plugin\Quote;

use Magento\Framework\GraphQl\Exception\GraphQlInputException;
use Magento\Quote\Api\CartManagementInterface;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityWebapi\Service\CartVelocity;

/**
 * GuestCartManagement::createEmptyCart, REST POST /V1/guest-carts and GraphQL createEmptyCart and
 * createGuestCart all delegate here, so one plugin counts every anonymous cart exactly once.
 */
class CartCreationPlugin
{
    public function __construct(
        private readonly CartVelocity $cartVelocity,
        private readonly LoggerInterface $logger
    ) {
    }

    public function beforeCreateEmptyCart(CartManagementInterface $subject): void
    {
        try {
            $refuse = $this->cartVelocity->register(time());
        } catch (\Throwable $e) {
            $this->logger->warning('[SecurityWebapi] cart velocity failed open: ' . $e->getMessage());
            return;
        }

        if ($refuse) {
            throw new GraphQlInputException(__('Too many carts'));
        }
    }
}
