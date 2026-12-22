<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Plugin;

use Magento\Customer\Model\AccountManagement;
use Magento\Framework\App\Area;
use Magento\Framework\Exception\LocalizedException;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt;
use SamJUK\SecurityAccount\Service\AttemptRecorder;
use SamJUK\SecurityAccount\Service\RequestContext;
use SamJUK\SecurityAccount\Service\VelocityGuard;

/**
 * Storefront forgot-password and REST PUT /V1/customers/password. Sorted after core's
 * Magento_Security plugin, so a request core refuses never gets here; CoreResetThrottle
 * counts those. GraphQL is counted at its resolver (GraphQlPasswordReset) because the resolver
 * rejects unknown addresses before calling this method. Admin-initiated resets are ignored.
 */
class PasswordReset
{
    public const MESSAGE = 'We received too many requests for password resets. Please wait and try again later.';

    public function __construct(
        private readonly VelocityGuard $velocity,
        private readonly AttemptRecorder $recorder,
        private readonly RequestContext $context
    ) {
    }

    /**
     * @param mixed $email
     * @param mixed $template
     * @param mixed $websiteId
     */
    public function aroundInitiatePasswordReset(AccountManagement $subject, callable $proceed, $email, $template, $websiteId = null)
    {
        if (!$this->context->isStorefrontOrApi() || $this->context->area() === Area::AREA_GRAPHQL) {
            return $proceed($email, $template, $websiteId);
        }

        $channel = $this->context->customerChannel();
        if ($this->velocity->assess(VelocityGuard::RESET, $email, $channel)) {
            $this->recorder->customerRequest(Attempt::ACTION_RESET, Attempt::OUTCOME_LOCKED, $email, $channel);
            throw new LocalizedException(__(self::MESSAGE));
        }

        try {
            $result = $proceed($email, $template, $websiteId);
        } catch (\Throwable $e) {
            $this->recorder->customerRequest(Attempt::ACTION_RESET, Attempt::OUTCOME_FAILURE, $email, $channel);
            throw $e;
        }
        $this->recorder->customerRequest(Attempt::ACTION_RESET, Attempt::OUTCOME_SUCCESS, $email, $channel);

        return $result;
    }
}
