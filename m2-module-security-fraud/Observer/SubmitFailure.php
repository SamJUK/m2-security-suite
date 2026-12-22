<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Observer;

use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Magento\Quote\Model\Quote;
use SamJUK\SecurityFraud\Service\AttemptLog;
use SamJUK\SecurityFraud\Service\Detector;
use SamJUK\SecurityFraud\Service\Guard;

/**
 * sales_model_service_quote_submit_failure. Core wraps an exception thrown here and replaces
 * the customer's error with it (QuoteManagement::rollbackAddresses), so nothing may escape.
 */
class SubmitFailure implements ObserverInterface
{
    public function __construct(
        private readonly AttemptLog $log,
        private readonly Detector $detector,
        private readonly Guard $guard
    ) {
    }

    public function execute(Observer $observer): void
    {
        $this->guard->run(function () use ($observer): void {
            $quote = $observer->getEvent()->getData('quote');
            $exception = $observer->getEvent()->getData('exception');
            if (!$quote instanceof Quote) {
                return;
            }
            $attempt = $this->log->fail($quote, $exception instanceof \Throwable ? $exception : null);
            if ($attempt !== null) {
                $this->detector->onFailure($attempt);
            }
        }, 'recording a failed checkout');
    }
}
