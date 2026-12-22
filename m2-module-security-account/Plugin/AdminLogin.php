<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Plugin;

use Magento\Backend\Model\Auth;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt;
use SamJUK\SecurityAccount\Service\AdminIpAllowlist;
use SamJUK\SecurityAccount\Service\AttemptRecorder;
use SamJUK\SecurityAccount\Service\BreachedPassword;
use SamJUK\SecurityAccount\Service\RequestContext;

/**
 * Admin form login. Failures are recorded by the backend_auth_user_login_failed observer,
 * which still carries the original exception (Auth::login rewraps it, so a UserLockedException
 * is not visible here).
 */
class AdminLogin
{
    public function __construct(
        private readonly AttemptRecorder $recorder,
        private readonly AdminIpAllowlist $allowlist,
        private readonly BreachedPassword $breached
    ) {
    }

    /**
     * @param mixed $username
     * @param mixed $password
     */
    public function aroundLogin(Auth $subject, callable $proceed, $username, $password)
    {
        $this->allowlist->enforce(RequestContext::CHANNEL_WEB);
        $result = $proceed($username, $password);

        $user = $subject->getUser();
        if ($user && $user->getId()) {
            $this->recorder->adminLogin(
                Attempt::OUTCOME_SUCCESS,
                $user->getUserName() ?: $username,
                RequestContext::CHANNEL_WEB,
                (int) $user->getId()
            );
            $this->breached->checkLogin('admin', (int) $user->getId(), $password, RequestContext::CHANNEL_WEB, (string) $user->getUserName());
        }

        return $result;
    }
}
