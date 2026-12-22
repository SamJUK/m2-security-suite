<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Plugin;

use Magento\Customer\Api\Data\CustomerInterface;
use Magento\Customer\Model\AccountManagement;
use Magento\Framework\Exception\InputException;
use Magento\Framework\Exception\LocalizedException;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt;
use SamJUK\SecurityAccount\Service\AttemptRecorder;
use SamJUK\SecurityAccount\Service\BreachedPassword;
use SamJUK\SecurityAccount\Service\RequestContext;
use SamJUK\SecurityAccount\Service\VelocityGuard;

/**
 * Storefront CreatePost, REST POST /V1/customers and GraphQL createCustomer / createCustomerV2
 * all call createAccount, which calls createAccountWithPasswordHash on $this (intercepted too),
 * so only the outermost call counts. Admin, import and CLI creation are ignored.
 */
class Registration
{
    public const MESSAGE = 'We can\'t save the customer.';

    private int $depth = 0;

    public function __construct(
        private readonly VelocityGuard $velocity,
        private readonly AttemptRecorder $recorder,
        private readonly RequestContext $context,
        private readonly BreachedPassword $breached
    ) {
    }

    /**
     * @param mixed $password
     * @param mixed $redirectUrl
     */
    public function aroundCreateAccount(
        AccountManagement $subject,
        callable $proceed,
        CustomerInterface $customer,
        $password = null,
        $redirectUrl = ''
    ) {
        return $this->register($customer, fn () => $proceed($customer, $password, $redirectUrl), $password);
    }

    /**
     * @param mixed $hash
     * @param mixed $redirectUrl
     */
    public function aroundCreateAccountWithPasswordHash(
        AccountManagement $subject,
        callable $proceed,
        CustomerInterface $customer,
        $hash,
        $redirectUrl = ''
    ) {
        return $this->register($customer, fn () => $proceed($customer, $hash, $redirectUrl), null);
    }

    private function register(CustomerInterface $customer, callable $proceed, mixed $password): mixed
    {
        if ($this->depth > 0 || !$this->context->isStorefrontOrApi()) {
            return $proceed();
        }

        $this->depth++;
        try {
            $email = $customer->getEmail();
            $channel = $this->context->customerChannel();
            if ($this->velocity->assess(VelocityGuard::REGISTER, $email, $channel)) {
                $this->recorder->customerRequest(Attempt::ACTION_REGISTER, Attempt::OUTCOME_LOCKED, $email, $channel);
                throw new LocalizedException(__(self::MESSAGE));
            }
            if ($password !== null && $this->breached->checkNewPassword('register', $password, null, $channel)) {
                $this->recorder->customerRequest(Attempt::ACTION_REGISTER, Attempt::OUTCOME_FAILURE, $email, $channel);
                throw new InputException(__(BreachedPassword::MESSAGE));
            }

            try {
                $created = $proceed();
            } catch (\Throwable $e) {
                $this->recorder->customerRequest(Attempt::ACTION_REGISTER, Attempt::OUTCOME_FAILURE, $email, $channel);
                throw $e;
            }
            $id = $created instanceof CustomerInterface ? (int) $created->getId() : 0;
            $this->recorder->customerRequest(Attempt::ACTION_REGISTER, Attempt::OUTCOME_SUCCESS, $email, $channel, $id ?: null);

            return $created;
        } finally {
            $this->depth--;
        }
    }
}
