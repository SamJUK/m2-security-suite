<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Plugin;

use Magento\Quote\Api\Data\PaymentInterface;
use Magento\Quote\Api\PaymentMethodManagementInterface;
use SamJUK\SecurityFraud\Service\PaymentInfoVelocity;

/**
 * Every payment save lands here once: REST set-payment-information and payment-information
 * (customer and guest), selected-payment-method, and GraphQL setPaymentMethodOnCart.
 */
class PaymentMethodSave
{
    public function __construct(
        private readonly PaymentInfoVelocity $velocity
    ) {
    }

    public function beforeSet(PaymentMethodManagementInterface $subject, $cartId, PaymentInterface $method): ?array
    {
        $this->velocity->record((int) $cartId);
        return null;
    }
}
