<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Observer;

use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Magento\Quote\Model\Quote;
use Magento\Sales\Api\Data\OrderInterface;
use SamJUK\SecurityFraud\Service\AttemptLog;
use SamJUK\SecurityFraud\Service\Guard;
use SamJUK\SecurityFraud\Service\OrderHold;

/**
 * Multishipping includes failed, unsaved orders in checkout_submit_all_after.
 */
class SubmitAfter implements ObserverInterface
{
    public function __construct(
        private readonly AttemptLog $log,
        private readonly OrderHold $hold,
        private readonly Guard $guard
    ) {
    }

    public function execute(Observer $observer): void
    {
        $event = $observer->getEvent();
        $quote = $event->getData('quote');
        $quote = $quote instanceof Quote ? $quote : null;
        $orders = $event->getData('orders') ?: [$event->getData('order')];

        foreach ($orders as $order) {
            if ($order instanceof OrderInterface && $order->getEntityId()) {
                $this->guard->run(function () use ($order, $quote): void {
                    $attempt = $this->log->placed($order, $quote);
                    if ($attempt !== null) {
                        $this->hold->apply($order, $attempt);
                    }
                }, 'recording a placed order');
            }
        }
    }
}
