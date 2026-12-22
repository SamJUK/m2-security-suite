<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Plugin;

use Magento\CustomerGraphQl\Model\Resolver\RequestPasswordResetEmail;
use Magento\Framework\GraphQl\Config\Element\Field;
use Magento\Framework\GraphQl\Exception\GraphQlInputException;
use Magento\Framework\GraphQl\Schema\Type\ResolveInfo;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt;
use SamJUK\SecurityAccount\Service\AttemptRecorder;
use SamJUK\SecurityAccount\Service\RequestContext;
use SamJUK\SecurityAccount\Service\VelocityGuard;

/**
 * GraphQL requestPasswordResetEmail answers "Cannot reset the customer's password" for an
 * unknown address before AccountManagement is called, and core's reset throttle skips the
 * GraphQL area, so the resolver is the only place the whole enumeration run is visible.
 */
class GraphQlPasswordReset
{
    public function __construct(
        private readonly VelocityGuard $velocity,
        private readonly AttemptRecorder $recorder
    ) {
    }

    /**
     * @param mixed $context
     */
    public function aroundResolve(
        RequestPasswordResetEmail $subject,
        callable $proceed,
        Field $field,
        $context,
        ResolveInfo $info,
        ?array $value = null,
        ?array $args = null
    ) {
        $email = $args['email'] ?? null;
        if (!is_string($email) || $email === '') {
            return $proceed($field, $context, $info, $value, $args);
        }

        $channel = RequestContext::CHANNEL_GRAPHQL;
        if ($this->velocity->assess(VelocityGuard::RESET, $email, $channel)) {
            $this->recorder->customerRequest(Attempt::ACTION_RESET, Attempt::OUTCOME_LOCKED, $email, $channel);
            throw new GraphQlInputException(__('Cannot reset the customer\'s password'));
        }

        try {
            $result = $proceed($field, $context, $info, $value, $args);
        } catch (\Throwable $e) {
            $this->recorder->customerRequest(Attempt::ACTION_RESET, Attempt::OUTCOME_FAILURE, $email, $channel);
            throw $e;
        }
        $this->recorder->customerRequest(Attempt::ACTION_RESET, Attempt::OUTCOME_SUCCESS, $email, $channel);

        return $result;
    }
}
