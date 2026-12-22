<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Plugin;

use Magento\Framework\Exception\AuthenticationException;
use Magento\Integration\Model\CustomerTokenService;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt;
use SamJUK\SecurityAccount\Service\AttemptRecorder;
use SamJUK\SecurityAccount\Service\RequestContext;

/**
 * CustomerTokenService throttles (oauth/authentication_lock) before it calls authenticate,
 * so a throttled REST or GraphQL attempt never reaches the CustomerLogin plugin. Those are
 * recorded here as locked.
 */
class CustomerToken
{
    public function __construct(
        private readonly AttemptRecorder $recorder,
        private readonly RequestContext $context
    ) {
    }

    /**
     * @param mixed $username
     * @param mixed $password
     */
    public function aroundCreateCustomerAccessToken(
        CustomerTokenService $subject,
        callable $proceed,
        $username,
        $password
    ) {
        $this->context->enterCustomerToken();
        try {
            return $proceed($username, $password);
        } catch (AuthenticationException $e) {
            if (!$this->context->wasAuthenticateReached()) {
                $this->recorder->customerLogin(Attempt::OUTCOME_LOCKED, $username);
            }
            throw $e;
        } finally {
            $this->context->leaveCustomerToken();
        }
    }
}
