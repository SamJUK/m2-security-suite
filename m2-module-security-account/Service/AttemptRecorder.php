<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Service;

use SamJUK\SecurityAccount\Model\AttemptRecord;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt;

/**
 * Every public method is safe to call from an authentication plugin: faults are logged and
 * swallowed, the caller's own exception is never replaced.
 */
class AttemptRecorder
{
    public function __construct(
        private readonly Attempt $resource,
        private readonly Identity $identity,
        private readonly RequestContext $context,
        private readonly LoginDetector $detector,
        private readonly AdminNetworks $adminNetworks,
        private readonly Guard $guard
    ) {
    }

    public function customerLogin(string $outcome, mixed $email, ?int $customerId = null, ?string $channel = null): void
    {
        $this->guard->run(function () use ($outcome, $email, $customerId, $channel): void {
            $record = $this->build(
                Identity::KIND_CUSTOMER,
                Attempt::ACTION_LOGIN,
                $outcome,
                $email,
                $channel ?? $this->context->customerChannel(),
                $customerId
            );
            $this->resource->insert($record->toRow());
            $this->detector->inspect($record, $email);
        }, 'recording a customer login');
    }

    public function adminLogin(string $outcome, mixed $username, string $channel, ?int $userId = null): void
    {
        $this->guard->run(function () use ($outcome, $username, $channel, $userId): void {
            $record = $this->build(Identity::KIND_ADMIN, Attempt::ACTION_LOGIN, $outcome, $username, $channel, $userId);
            if ($outcome === Attempt::OUTCOME_SUCCESS) {
                $this->guard->run(fn () => $this->adminNetworks->check($record), 'checking admin networks');
            }
            $this->resource->insert($record->toRow());
            $this->detector->inspect($record, $username);
        }, 'recording an admin login');
    }

    /**
     * A password reset or registration request, recorded after core has answered.
     */
    public function customerRequest(string $action, string $outcome, mixed $email, string $channel, ?int $customerId = null): void
    {
        $this->guard->run(function () use ($action, $outcome, $email, $channel, $customerId): void {
            $record = $this->build(Identity::KIND_CUSTOMER, $action, $outcome, $email, $channel, $customerId);
            $this->resource->insert($record->toRow());
        }, 'recording a ' . $action . ' request');
    }

    public function build(
        string $kind,
        string $action,
        string $outcome,
        mixed $username,
        string $channel,
        ?int $userId,
        ?int $now = null
    ): AttemptRecord {
        $ip = $this->context->ip();
        $userAgent = $this->context->userAgent();
        $isAdmin = $kind === Identity::KIND_ADMIN;

        return new AttemptRecord(
            kind: $kind,
            action: $action,
            outcome: $outcome,
            usernameHash: $this->identity->hash($kind, $username),
            username: $isAdmin ? Identity::adminUsername($username) : null,
            emailDomain: $isAdmin ? null : Identity::emailDomain($username),
            userId: $userId,
            ip: $ip,
            ipPrefix: Identity::ipPrefix($ip),
            userAgentHash: $userAgent === null ? null : hash('sha256', $userAgent),
            channel: $channel,
            createdAt: $now ?? time(),
            ipAttributable: $this->context->isAttributable($ip)
        );
    }
}
