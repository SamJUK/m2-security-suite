<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Plugin;

use Magento\Customer\Model\AccountManagement;
use Magento\Framework\Exception\InputException;
use SamJUK\SecurityAccount\Service\BreachedPassword;
use SamJUK\SecurityAccount\Service\RequestContext;

/**
 * New customer passwords: account edit form (changePassword), REST /V1/customers/me/password
 * and GraphQL changeCustomerPassword (changePasswordById), and the reset-link form, REST and
 * GraphQL resetPassword (resetPassword). Only the breached-password check runs here.
 */
class PasswordChange
{
    public function __construct(
        private readonly BreachedPassword $breached,
        private readonly RequestContext $context
    ) {
    }

    /**
     * @param mixed $email
     * @param mixed $currentPassword
     * @param mixed $newPassword
     */
    public function beforeChangePassword(AccountManagement $subject, $email, $currentPassword, $newPassword): ?array
    {
        $this->check('change', $newPassword, null);
        return null;
    }

    /**
     * @param mixed $customerId
     * @param mixed $currentPassword
     * @param mixed $newPassword
     */
    public function beforeChangePasswordById(AccountManagement $subject, $customerId, $currentPassword, $newPassword): ?array
    {
        $this->check('change', $newPassword, is_numeric($customerId) ? (int) $customerId : null);
        return null;
    }

    /**
     * @param mixed $email
     * @param mixed $resetToken
     * @param mixed $newPassword
     */
    public function beforeResetPassword(AccountManagement $subject, $email, $resetToken, $newPassword): ?array
    {
        $this->check('reset', $newPassword, null);
        return null;
    }

    private function check(string $context, mixed $password, ?int $customerId): void
    {
        if ($this->breached->checkNewPassword($context, $password, $customerId, $this->context->customerChannel())) {
            throw new InputException(__(BreachedPassword::MESSAGE));
        }
    }
}
