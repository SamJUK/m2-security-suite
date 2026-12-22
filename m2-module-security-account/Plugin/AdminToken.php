<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Plugin;

use Magento\Framework\Exception\AuthenticationException;
use Magento\Integration\Model\AdminTokenService;
use Magento\Integration\Model\Oauth\Token\RequestLog\Config as RequestLogConfig;
use Magento\Integration\Model\Oauth\Token\RequestLog\ReaderInterface;
use Magento\Integration\Model\Oauth\Token\RequestThrottler;
use Magento\User\Model\ResourceModel\User as UserResource;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt;
use SamJUK\SecurityAccount\Service\AdminIpAllowlist;
use SamJUK\SecurityAccount\Service\AttemptRecorder;
use SamJUK\SecurityAccount\Service\BreachedPassword;
use SamJUK\SecurityAccount\Service\Guard;
use SamJUK\SecurityAccount\Service\RequestContext;

/**
 * REST and SOAP /V1/integration/admin/token. With Magento_TwoFactorAuth enabled the same
 * route and every /V1/tfa/provider/{provider}/authenticate endpoint call this service for the
 * password check before the second factor, so one plugin covers all of them. A success here
 * means the password was right, whatever 2FA does next.
 */
class AdminToken
{
    public function __construct(
        private readonly AttemptRecorder $recorder,
        private readonly ReaderInterface $requestLog,
        private readonly RequestLogConfig $requestLogConfig,
        private readonly UserResource $userResource,
        private readonly AdminIpAllowlist $allowlist,
        private readonly BreachedPassword $breached,
        private readonly Guard $guard
    ) {
    }

    /**
     * @param mixed $username
     * @param mixed $password
     */
    public function aroundCreateAdminAccessToken(AdminTokenService $subject, callable $proceed, $username, $password)
    {
        $this->allowlist->enforce(RequestContext::CHANNEL_TOKEN_ADMIN);
        $throttled = $this->guard->run(fn (): bool => $this->isThrottled($username), 'reading the token throttle', false);

        try {
            $token = $proceed($username, $password);
        } catch (AuthenticationException $e) {
            $outcome = $throttled ? Attempt::OUTCOME_LOCKED : Attempt::OUTCOME_FAILURE;
            $this->recorder->adminLogin($outcome, $username, RequestContext::CHANNEL_TOKEN_ADMIN);
            throw $e;
        }

        $userId = $this->guard->run(fn (): ?int => $this->userId($username), 'loading the admin user');
        $this->recorder->adminLogin(Attempt::OUTCOME_SUCCESS, $username, RequestContext::CHANNEL_TOKEN_ADMIN, $userId);
        $this->breached->checkLogin('admin', $userId, $password, RequestContext::CHANNEL_TOKEN_ADMIN, is_scalar($username) ? (string) $username : null);

        return $token;
    }

    private function isThrottled(mixed $username): bool
    {
        return is_scalar($username) && $this->requestLog->getFailuresCount(
            (string) $username,
            RequestThrottler::USER_TYPE_ADMIN
        ) >= $this->requestLogConfig->getMaxFailuresCount();
    }

    private function userId(mixed $username): ?int
    {
        $row = is_scalar($username) ? $this->userResource->loadByUsername((string) $username) : false;
        return is_array($row) && isset($row['user_id']) ? (int) $row['user_id'] : null;
    }
}
