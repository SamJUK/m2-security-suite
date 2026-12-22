<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Plugin;

use Magento\Framework\Exception\NoSuchEntityException;
use Magento\Quote\Api\CouponManagementInterface;
use SamJUK\SecurityFraud\Service\CouponGuard;

/**
 * REST PUT /V1/carts/mine/coupons/:code and /V1/guest-carts/:id/coupons/:code, and GraphQL
 * applyCouponToCart, all end in CouponManagementInterface::set.
 */
class CouponApi
{
    public function __construct(
        private readonly CouponGuard $coupons
    ) {
    }

    public function aroundSet(CouponManagementInterface $subject, callable $proceed, $cartId, $couponCode)
    {
        if ($this->coupons->isBlocked()) {
            throw new NoSuchEntityException(__(CouponGuard::INVALID_MESSAGE));
        }
        try {
            return $proceed($cartId, $couponCode);
        } catch (NoSuchEntityException $e) {
            if (CouponGuard::isInvalidCodeFailure($e)) {
                $this->coupons->recordInvalid((string) $couponCode);
            }
            throw $e;
        }
    }
}
