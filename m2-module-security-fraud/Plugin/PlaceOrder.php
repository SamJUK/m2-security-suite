<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Plugin;

use Magento\Framework\Exception\LocalizedException;
use Magento\Quote\Api\Data\PaymentInterface;
use Magento\Quote\Model\QuoteManagement;
use SamJUK\SecurityFraud\Service\AttemptLog;
use SamJUK\SecurityFraud\Service\Detector;
use SamJUK\SecurityFraud\Service\Gate;
use SamJUK\SecurityFraud\Service\Guard;
use SamJUK\SecurityFraud\Service\SignatureMatcher;

/**
 * Every storefront placement (web checkout, REST customer and guest, the guest-cart PUT route,
 * GraphQL placeOrder) passes through QuoteManagement::placeOrder before payment is authorised.
 */
class PlaceOrder
{
    public function __construct(
        private readonly AttemptLog $log,
        private readonly Gate $gate,
        private readonly Detector $detector,
        private readonly SignatureMatcher $signatures,
        private readonly Guard $guard
    ) {
    }

    public function beforePlaceOrder(QuoteManagement $subject, $cartId, ?PaymentInterface $paymentMethod = null): ?array
    {
        $refused = $this->guard->run(function () use ($cartId, $paymentMethod): bool {
            $attempt = $this->log->begin((int) $cartId, $paymentMethod?->getMethod());
            $reason = $this->gate->refusal($attempt) ?? $this->signatures->check($attempt);
            if ($reason !== null) {
                $this->log->block($attempt, $reason);
                $this->guard->run(fn () => $this->gate->deactivateQuote($attempt->quoteId), 'deactivating a blocked cart');
                return true;
            }
            $this->detector->onAttempt($attempt);
            return false;
        }, 'recording a checkout attempt', false);

        if ($refused) {
            throw new LocalizedException(__('Unable to place the order. Please contact us.'));
        }
        return null;
    }
}
