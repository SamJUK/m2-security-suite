<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Service;

use SamJUK\SecurityAccount\Model\AttemptRecord;
use SamJUK\SecurityAccount\Model\Config;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt;
use SamJUK\SecurityBase\Model\Severity;

/**
 * Password reset and registration requests per IP, and per account (reset) or email domain
 * (registration), across the storefront, REST and GraphQL. Core Magento_Security already caps
 * resets per email and IP on the storefront and REST; this adds the cross-channel count
 * (GraphQL is not throttled by core) and the fan-out of one IP over many addresses.
 */
class VelocityGuard
{
    public const RESET = Attempt::ACTION_RESET;
    public const REGISTER = Attempt::ACTION_REGISTER;

    public function __construct(
        private readonly Config $config,
        private readonly Attempt $attempts,
        private readonly AttemptRecorder $recorder,
        private readonly AlertThrottle $throttle,
        private readonly EventLogger $events,
        private readonly CustomerLookup $customers,
        private readonly Guard $guard
    ) {
    }

    /**
     * Counts this request against its limits and alerts once per window.
     *
     * @return bool true when the request must be refused (block mode, over a limit)
     */
    public function assess(string $action, mixed $email, string $channel, ?int $now = null): bool
    {
        return (bool) $this->guard->run(function () use ($action, $email, $channel, $now): bool {
            $rules = $this->config->getVelocity($action);
            if ($rules['mode'] === Config::MODE_OFF) {
                return false;
            }

            $attempt = $this->recorder->build('customer', $action, Attempt::OUTCOME_SUCCESS, $email, $channel, null, $now);
            $since = $attempt->createdAt - $rules['window'];
            $refuse = false;

            foreach ($this->keys($attempt, $action, $rules) as [$type, $filter, $threshold]) {
                $count = $this->attempts->count(['action' => $action] + $filter, $since) + 1;
                if ($count >= $threshold) {
                    $this->alert($action, $type, $attempt, $email, $count, $threshold, $rules);
                }
                $refuse = $refuse || $count > $threshold;
            }

            return $refuse && $rules['mode'] === Config::MODE_BLOCK;
        }, 'assessing ' . $action . ' velocity', false);
    }

    /**
     * @return array<array{0: string, 1: array, 2: int}> type, filter, threshold
     */
    private function keys(AttemptRecord $attempt, string $action, array $rules): array
    {
        $keys = [];
        if ($attempt->ipAttributable) {
            $keys[] = ['ip', ['ip' => $attempt->ip], $rules['ip_threshold']];
        }
        if ($action === self::RESET) {
            $keys[] = ['email', ['username_hash' => $attempt->usernameHash], $rules['key_threshold']];
        } elseif ($attempt->emailDomain !== null) {
            $keys[] = ['domain', ['email_domain' => $attempt->emailDomain], $rules['key_threshold']];
        }
        return $keys;
    }

    private function alert(string $action, string $type, AttemptRecord $attempt, mixed $email, int $count, int $threshold, array $rules): void
    {
        [$entityType, $entityId, $subject] = match ($type) {
            'ip' => ['ip', $attempt->ip, $attempt->ip],
            'domain' => ['email_domain', $attempt->emailDomain, '@' . $attempt->emailDomain],
            default => $this->account($attempt, $email),
        };
        $key = $action . '.' . $type . '.' . $entityId;
        if ($this->throttle->isClaimed($key)) {
            return;
        }
        $this->throttle->claim($key, $rules['window']);

        $this->events->log(
            Severity::MEDIUM,
            $action === self::RESET ? 'account.reset.flood' : 'account.register.flood',
            sprintf(
                '%d %s requests for %s in %d seconds (limit %d, latest via %s)',
                $count,
                $action === self::RESET ? 'password reset' : 'registration',
                $subject,
                $rules['window'],
                $threshold,
                $attempt->channel
            ),
            $entityType,
            $entityId,
            [
                'by' => $type,
                'count' => $count,
                'threshold' => $threshold,
                'window' => $rules['window'],
                'mode' => $rules['mode'],
                'channel' => $attempt->channel,
                'ip' => $attempt->ip,
                'email_domain' => $attempt->emailDomain,
                'username_hash' => $attempt->usernameHash,
            ]
        );
    }

    private function account(AttemptRecord $attempt, mixed $email): array
    {
        $ids = $this->customers->idsByEmail($email);
        return $ids === []
            ? ['username_hash', $attempt->usernameHash, 'an unknown address @' . ($attempt->emailDomain ?? '?')]
            : ['customer', implode(',', $ids), 'customer ' . implode(',', $ids)];
    }
}
