<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Plugin;

use Magento\Customer\Api\Data\CustomerInterface;
use Magento\Customer\Model\AccountManagement;
use Magento\Framework\Exception\AuthenticationException;
use Magento\Framework\Exception\State\UserLockedException;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt;
use SamJUK\SecurityAccount\Service\AttemptRecorder;
use SamJUK\SecurityAccount\Service\BreachedPassword;
use SamJUK\SecurityAccount\Service\RequestContext;

/**
 * The one point every customer credential check passes: the storefront form and checkout
 * popup (LoginPost, Ajax\Login), REST /V1/integration/customer/token and GraphQL
 * generateCustomerToken (both through CustomerTokenService). Login as Customer uses
 * Session::loginById and never gets here.
 */
class CustomerLogin
{
    public function __construct(
        private readonly AttemptRecorder $recorder,
        private readonly RequestContext $context,
        private readonly BreachedPassword $breached
    ) {
    }

    /**
     * @param mixed $username
     * @param mixed $password
     */
    public function aroundAuthenticate(AccountManagement $subject, callable $proceed, $username, $password)
    {
        $this->context->markAuthenticateReached();
        try {
            $customer = $proceed($username, $password);
        } catch (AuthenticationException $e) {
            $this->recorder->customerLogin(self::outcomeFor($e), $username);
            throw $e;
        }

        $customerId = $customer instanceof CustomerInterface ? (int) $customer->getId() : 0;
        $this->recorder->customerLogin(Attempt::OUTCOME_SUCCESS, $username, $customerId ?: null);
        $this->breached->checkLogin('customer', $customerId ?: null, $password, $this->context->customerChannel());

        return $customer;
    }

    public static function outcomeFor(\Throwable $e): string
    {
        return $e instanceof UserLockedException ? Attempt::OUTCOME_LOCKED : Attempt::OUTCOME_FAILURE;
    }
}
