<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Observer;

use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use SamJUK\SecurityAccount\Plugin\CustomerLogin;
use SamJUK\SecurityAccount\Service\AttemptRecorder;
use SamJUK\SecurityAccount\Service\RequestContext;

/**
 * backend_auth_user_login_failed: dispatched by Backend\Model\Auth::login (and the Adobe IMS
 * login) with the original exception, so a Magento_User lockout shows as locked.
 */
class AdminLoginFailed implements ObserverInterface
{
    public function __construct(
        private readonly AttemptRecorder $recorder
    ) {
    }

    public function execute(Observer $observer): void
    {
        $exception = $observer->getEvent()->getData('exception');
        $outcome = CustomerLogin::outcomeFor($exception instanceof \Throwable ? $exception : new \RuntimeException());
        $this->recorder->adminLogin($outcome, $observer->getEvent()->getData('user_name'), RequestContext::CHANNEL_WEB);
    }
}
