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
 * Runs inline after each recorded login attempt. Every rule is a COUNT over the attempts table
 * inside its window, skipped entirely while that rule's alert for the same key is throttled.
 */
class LoginDetector
{
    private const GLOBAL_WINDOW = 300;
    private const GLOBAL_ALERT_TTL = 3600;
    private const LOCKED_ALERT_TTL = 600;

    public function __construct(
        private readonly Config $config,
        private readonly Attempt $attempts,
        private readonly AlertThrottle $throttle,
        private readonly EventLogger $events,
        private readonly Responder $responder,
        private readonly Baseline $baseline,
        private readonly CustomerLookup $customers
    ) {
    }

    public function inspect(AttemptRecord $attempt, mixed $rawUsername): void
    {
        if ($attempt->action !== Attempt::ACTION_LOGIN) {
            return;
        }
        if ($attempt->outcome === Attempt::OUTCOME_SUCCESS) {
            $this->takeover($attempt);
            return;
        }

        if ($attempt->outcome === Attempt::OUTCOME_LOCKED) {
            $this->locked($attempt, $rawUsername);
        }
        $this->bruteForceIp($attempt);
        $this->bruteForceUser($attempt, $rawUsername);
        $this->stuffingIp($attempt);
        $this->globalSpike($attempt);
    }

    private function bruteForceIp(AttemptRecord $attempt): void
    {
        if (!$attempt->ipAttributable) {
            return;
        }
        $mode = $this->config->getBruteForceIpMode();
        $threshold = $this->config->getBruteForceIpThreshold($attempt->kind);
        $window = $this->config->getBruteForceIpWindow();

        $this->rule(
            'bruteforce.ip.' . $attempt->kind . '.' . $attempt->ip,
            $mode,
            $window,
            $threshold,
            fn (): int => $this->attempts->count(
                ['action' => Attempt::ACTION_LOGIN, 'kind' => $attempt->kind, 'ip' => $attempt->ip, 'outcome' => Attempt::FAILED],
                $attempt->createdAt - $window
            ),
            function (int $count) use ($attempt, $mode, $threshold, $window): void {
                $blocked = $mode === Config::MODE_BLOCK
                    && $this->responder->blockIp($attempt->ip, sprintf('%d failed %s logins in %ds', $count, $attempt->kind, $window));
                $this->events->log(
                    Severity::HIGH,
                    'account.bruteforce.ip',
                    sprintf('%d failed %s logins from %s in %d seconds', $count, $attempt->kind, $attempt->ip, $window),
                    'ip',
                    $attempt->ip,
                    $this->data($attempt, $count, $threshold, $window, $mode) + ['blocked' => $blocked]
                );
            }
        );
    }

    private function bruteForceUser(AttemptRecord $attempt, mixed $rawUsername): void
    {
        $mode = $this->config->getBruteForceUserMode();
        $threshold = $this->config->getBruteForceUserThreshold();
        $window = $this->config->getBruteForceUserWindow();
        $filters = ['action' => Attempt::ACTION_LOGIN, 'kind' => $attempt->kind, 'username_hash' => $attempt->usernameHash, 'outcome' => Attempt::FAILED];

        $this->rule(
            'bruteforce.user.' . $attempt->usernameHash,
            $mode,
            $window,
            $threshold,
            fn (): int => $this->attempts->count($filters, $attempt->createdAt - $window),
            function (int $count) use ($attempt, $rawUsername, $mode, $threshold, $window, $filters): void {
                [$entityType, $entityId, $subject] = $this->target($attempt, $rawUsername);
                $ips = $this->attempts->count($filters, $attempt->createdAt - $window, 'ip');
                $this->events->log(
                    Severity::HIGH,
                    'account.bruteforce.user',
                    sprintf('%d failed logins for %s from %d IPs in %d seconds', $count, $subject, $ips, $window),
                    $entityType,
                    $entityId,
                    $this->data($attempt, $count, $threshold, $window, $mode) + ['distinct_ips' => $ips]
                );
            }
        );
    }

    private function stuffingIp(AttemptRecord $attempt): void
    {
        if (!$attempt->ipAttributable) {
            return;
        }
        $mode = $this->config->getStuffingIpMode();
        $threshold = $this->config->getStuffingIpThreshold();
        $window = $this->config->getStuffingIpWindow();

        $this->rule(
            'stuffing.ip.' . $attempt->ip,
            $mode,
            $window,
            $threshold,
            fn (): int => $this->attempts->count(
                ['action' => Attempt::ACTION_LOGIN, 'kind' => $attempt->kind, 'ip' => $attempt->ip, 'outcome' => Attempt::FAILED],
                $attempt->createdAt - $window,
                'username_hash'
            ),
            function (int $count) use ($attempt, $mode, $threshold, $window): void {
                $blocked = $mode === Config::MODE_BLOCK
                    && $this->responder->blockIp($attempt->ip, sprintf('Failed logins for %d accounts in %ds', $count, $window));
                $this->events->log(
                    Severity::HIGH,
                    'account.stuffing.ip',
                    sprintf('%s failed %s logins for %d different accounts in %d seconds', $attempt->ip, $attempt->kind, $count, $window),
                    'ip',
                    $attempt->ip,
                    $this->data($attempt, $count, $threshold, $window, $mode) + ['blocked' => $blocked]
                );
            }
        );
    }

    private function globalSpike(AttemptRecord $attempt): void
    {
        $mode = $this->config->getGlobalSpikeMode();
        $baseline = $this->baseline->perFiveMinutes();
        $threshold = Baseline::spikeThreshold($baseline, $this->config->getGlobalSpikeFloor(), $this->config->getGlobalSpikeMultiplier());

        $this->rule(
            'stuffing.global',
            $mode,
            self::GLOBAL_ALERT_TTL,
            $threshold + 1,
            fn (): int => $this->attempts->count(
                ['action' => Attempt::ACTION_LOGIN, 'outcome' => Attempt::FAILED],
                $attempt->createdAt - self::GLOBAL_WINDOW
            ),
            function (int $count) use ($attempt, $mode, $threshold, $baseline): void {
                $ips = $this->attempts->count(
                    ['action' => Attempt::ACTION_LOGIN, 'outcome' => Attempt::FAILED],
                    $attempt->createdAt - self::GLOBAL_WINDOW,
                    'ip'
                );
                $this->events->log(
                    Severity::CRITICAL,
                    'account.stuffing.global',
                    sprintf('%d failed logins from %d IPs in 5 minutes, threshold %d (baseline %.2f)', $count, $ips, $threshold, $baseline),
                    null,
                    null,
                    ['count' => $count, 'threshold' => $threshold, 'baseline_per_5min' => $baseline, 'distinct_ips' => $ips, 'mode' => $mode]
                );
            }
        );
    }

    private function takeover(AttemptRecord $attempt): void
    {
        if (!$attempt->ipAttributable) {
            return;
        }
        $mode = $this->config->getTakeoverMode();
        $threshold = $this->config->getTakeoverThreshold();
        $window = $this->config->getTakeoverWindow();

        $this->rule(
            'takeover.' . $attempt->ip . '.' . $attempt->usernameHash,
            $mode,
            $window,
            $threshold,
            fn (): int => $this->attempts->count(
                ['action' => Attempt::ACTION_LOGIN, 'ip' => $attempt->ip, 'outcome' => Attempt::FAILED],
                $attempt->createdAt - $window,
                null,
                $attempt->usernameHash
            ),
            function (int $count) use ($attempt, $mode, $threshold, $window): void {
                $subject = $attempt->kind === 'admin' ? 'admin ' . $attempt->username : 'customer ' . $attempt->userId;
                $this->events->log(
                    Severity::HIGH,
                    'account.takeover.suspect',
                    sprintf('Successful login as %s from %s after %d failed logins for other accounts in %d seconds', $subject, $attempt->ip, $count, $window),
                    $attempt->kind === 'admin' ? 'admin_user' : 'customer',
                    $attempt->userId === null ? null : (string) $attempt->userId,
                    $this->data($attempt, $count, $threshold, $window, $mode) + ['user_id' => $attempt->userId]
                );
            }
        );
    }

    private function locked(AttemptRecord $attempt, mixed $rawUsername): void
    {
        $key = 'locked.' . $attempt->usernameHash;
        if ($this->config->getLockedMode() === Config::MODE_OFF || $this->throttle->isClaimed($key)) {
            return;
        }
        $this->throttle->claim($key, self::LOCKED_ALERT_TTL);

        [$entityType, $entityId, $subject] = $this->target($attempt, $rawUsername);
        $this->events->log(
            Severity::LOW,
            'account.locked.attempt',
            sprintf('Login attempt on locked or throttled %s from %s via %s', $subject, $attempt->ip, $attempt->channel),
            $entityType,
            $entityId,
            $this->data($attempt, 1, 1, self::LOCKED_ALERT_TTL, Config::MODE_LOG)
        );
    }

    private function rule(string $key, string $mode, int $ttl, int $threshold, callable $count, callable $fire): void
    {
        if ($mode === Config::MODE_OFF || $this->throttle->isClaimed($key)) {
            return;
        }
        $total = $count();
        if ($total < $threshold) {
            return;
        }
        $this->throttle->claim($key, $ttl);
        $fire($total);
    }

    /**
     * @return array{0: string, 1: ?string, 2: string} entity type, entity id, human subject
     */
    private function target(AttemptRecord $attempt, mixed $rawUsername): array
    {
        if ($attempt->kind === 'admin') {
            return ['admin_user', $attempt->username, 'admin ' . $attempt->username];
        }
        $ids = $this->customers->idsByEmail($rawUsername);
        if ($ids !== []) {
            return ['customer', implode(',', $ids), 'customer ' . implode(',', $ids)];
        }
        return ['username_hash', $attempt->usernameHash, 'unknown customer @' . ($attempt->emailDomain ?? '?')];
    }

    private function data(AttemptRecord $attempt, int $count, int $threshold, int $window, string $mode): array
    {
        return [
            'kind' => $attempt->kind,
            'channel' => $attempt->channel,
            'ip' => $attempt->ip,
            'ip_prefix' => $attempt->ipPrefix,
            'username_hash' => $attempt->usernameHash,
            'email_domain' => $attempt->emailDomain,
            'count' => $count,
            'threshold' => $threshold,
            'window' => $window,
            'mode' => $mode,
        ];
    }
}
