<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Plugin;

use Magento\Framework\Exception\SecurityViolationException;
use Magento\Security\Model\PasswordResetRequestEvent;
use Magento\Security\Model\SecurityManager;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt;
use SamJUK\SecurityAccount\Service\AttemptRecorder;
use SamJUK\SecurityAccount\Service\RequestContext;
use SamJUK\SecurityAccount\Service\VelocityGuard;

/**
 * Core's reset throttle (customer/password/password_reset_protection_type, by IP or email by
 * default: one request per 10 minutes, five per hour) refuses in a before-plugin that runs
 * ahead of ours. Those refusals are what a flood looks like, so they are counted here as locked.
 */
class CoreResetThrottle
{
    public function __construct(
        private readonly VelocityGuard $velocity,
        private readonly AttemptRecorder $recorder,
        private readonly RequestContext $context
    ) {
    }

    /**
     * @param mixed $requestType
     * @param mixed $accountReference
     * @param mixed $longIp
     */
    public function aroundPerformSecurityCheck(
        SecurityManager $subject,
        callable $proceed,
        $requestType,
        $accountReference = null,
        $longIp = null
    ) {
        try {
            return $proceed($requestType, $accountReference, $longIp);
        } catch (SecurityViolationException $e) {
            if ((int) $requestType === PasswordResetRequestEvent::CUSTOMER_PASSWORD_RESET_REQUEST
                && $this->context->isStorefrontOrApi()
            ) {
                $channel = $this->context->customerChannel();
                $this->velocity->assess(VelocityGuard::RESET, $accountReference, $channel);
                $this->recorder->customerRequest(Attempt::ACTION_RESET, Attempt::OUTCOME_LOCKED, $accountReference, $channel);
            }
            throw $e;
        }
    }
}
