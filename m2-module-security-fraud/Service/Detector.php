<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Service;

use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\BlocklistService;
use SamJUK\SecurityFraud\Model\AttemptRecord;
use SamJUK\SecurityFraud\Model\Config;
use SamJUK\SecurityFraud\Model\ResourceModel\Attempt;

/**
 * Runs inline on each attempt and each failure. Every rule is a COUNT over the attempt table,
 * skipped while that rule's alert for the same key is throttled.
 */
class Detector
{
    private const GLOBAL_WINDOW = 300;
    private const STORE_WIDE_ALERT_TTL = 3600;

    public function __construct(
        private readonly Config $config,
        private readonly Attempt $attempts,
        private readonly AlertThrottle $throttle,
        private readonly Trips $trips,
        private readonly EventLogger $events,
        private readonly Baseline $baseline,
        private readonly BlocklistService $blocklist
    ) {
    }

    public function onAttempt(AttemptRecord $attempt): void
    {
        if (!$this->isStorefront($attempt) || !$attempt->ipAttributable) {
            return;
        }
        $this->keyed($attempt, 'fraud.velocity.ip', Severity::MEDIUM, Trips::IP, $attempt->ip,
            fn (int $since): int => $this->attempts->count(['ip' => $attempt->ip], $since),
            '%d checkout attempts from %s in %d seconds');
        $this->keyed($attempt, 'fraud.velocity.emails', Severity::HIGH, Trips::IP, $attempt->ip,
            fn (int $since): int => $this->attempts->count(['ip' => $attempt->ip], $since, 'email_hash'),
            '%d different emails tried at checkout from %s in %d seconds');
    }

    public function onFailure(AttemptRecord $attempt): void
    {
        if (!$this->isStorefront($attempt)) {
            return;
        }
        $failed = ['outcome' => Attempt::OUTCOME_FAILED];
        if ($attempt->ipAttributable) {
            $this->keyed($attempt, 'fraud.cardtest.ip', Severity::HIGH, Trips::IP, $attempt->ip,
                fn (int $since): int => $this->attempts->count($failed + ['ip' => $attempt->ip], $since),
                '%d failed payments from %s in %d seconds');
        }
        if ($attempt->emailHash !== null) {
            $this->keyed($attempt, 'fraud.cardtest.email', Severity::HIGH, Trips::EMAIL, $attempt->emailHash,
                fn (int $since): int => $this->attempts->count($failed + ['email_hash' => $attempt->emailHash], $since),
                '%d failed payments for one email (hash %s) in %d seconds');
        }
        if ($attempt->quoteId !== null) {
            $this->keyed($attempt, 'fraud.cardtest.quote', Severity::HIGH, Trips::QUOTE, (string) $attempt->quoteId,
                fn (int $since): int => $this->attempts->count($failed + ['quote_id' => $attempt->quoteId], $since),
                '%d failed payments on cart %s in %d seconds');
        }
        $this->globalSpike($attempt);
        $this->ratio($attempt);
    }

    public static function ratioCollapsed(int $attempts, int $failed, int $minAttempts, int $percent): bool
    {
        return $attempts >= $minAttempts && $failed * 100 > $percent * $attempts;
    }

    private function keyed(
        AttemptRecord $attempt,
        string $eventType,
        string $severity,
        string $subjectType,
        string $subject,
        callable $count,
        string $message
    ): void {
        $rule = $this->config->rule($eventType);
        $claim = $eventType . '.' . $subject;
        if ($rule['mode'] === Config::MODE_OFF || $this->throttle->isClaimed($claim)) {
            return;
        }
        $total = $count($attempt->createdAt - $rule['window']);
        if ($total < $rule['threshold']) {
            return;
        }

        $this->throttle->claim($claim, $rule['window']);
        $ttl = max($rule['window'], $this->config->getBlockTtl(), $this->config->getHoldLookback());
        $this->trips->record($subjectType, $subject, $eventType, $attempt->createdAt, $ttl);

        $blocked = $rule['mode'] === Config::MODE_BLOCK
            && $subjectType === Trips::IP
            && $this->blocklist->blockIp(
                $attempt->ip,
                sprintf('%s: %d in %ds', $eventType, $total, $rule['window']),
                EventLogger::MODULE,
                gmdate('Y-m-d H:i:s', $attempt->createdAt + $this->config->getBlockTtl())
            ) !== false;

        $this->events->log(
            $severity,
            $eventType,
            sprintf($message, $total, $subjectType === Trips::EMAIL ? substr($subject, 0, 12) : $subject, $rule['window']),
            $subjectType === Trips::EMAIL ? 'email_hash' : $subjectType,
            $subject,
            $this->data($attempt, $total, $rule['threshold'], $rule['window'], $rule['mode'])
                + ($subjectType === Trips::IP ? ['blocklisted' => $blocked] : [])
        );
    }

    private function globalSpike(AttemptRecord $attempt): void
    {
        $mode = $this->config->getGlobalMode();
        $claim = 'fraud.cardtest.global';
        if ($mode === Config::MODE_OFF || $this->throttle->isClaimed($claim)) {
            return;
        }
        $baseline = $this->baseline->perFiveMinutes();
        $threshold = Baseline::spikeThreshold($baseline, $this->config->getGlobalFloor(), $this->config->getGlobalMultiplier());
        $since = $attempt->createdAt - self::GLOBAL_WINDOW;
        $count = $this->attempts->count(['outcome' => Attempt::OUTCOME_FAILED], $since);
        if ($count <= $threshold) {
            return;
        }

        $this->throttle->claim($claim, self::STORE_WIDE_ALERT_TTL);
        $ips = $this->attempts->count(['outcome' => Attempt::OUTCOME_FAILED], $since, 'ip');
        $this->events->log(
            Severity::CRITICAL,
            'fraud.cardtest.global',
            sprintf('%d failed payments from %d IPs in 5 minutes, threshold %d (baseline %.2f)', $count, $ips, $threshold, $baseline),
            null,
            null,
            ['count' => $count, 'threshold' => $threshold, 'baseline_per_5min' => $baseline, 'distinct_ips' => $ips, 'mode' => $mode]
        );
    }

    private function ratio(AttemptRecord $attempt): void
    {
        $mode = $this->config->getRatioMode();
        $claim = 'fraud.cardtest.ratio';
        if ($mode === Config::MODE_OFF || $this->throttle->isClaimed($claim)) {
            return;
        }
        $window = $this->config->getRatioWindow();
        $since = $attempt->createdAt - $window;
        $total = $this->attempts->count([], $since);
        $minAttempts = $this->config->getRatioMinAttempts();
        if ($total < $minAttempts) {
            return;
        }
        $failed = $this->attempts->count(['outcome' => Attempt::OUTCOME_FAILED], $since);
        $percent = $this->config->getRatioPercent();
        if (!self::ratioCollapsed($total, $failed, $minAttempts, $percent)) {
            return;
        }

        $this->throttle->claim($claim, self::STORE_WIDE_ALERT_TTL);
        $placed = $this->attempts->count(['outcome' => Attempt::OUTCOME_PLACED], $since);
        $this->events->log(
            Severity::CRITICAL,
            'fraud.cardtest.ratio',
            sprintf('%d of %d checkout attempts failed in %d seconds (%d%%), %d placed', $failed, $total, $window, intdiv($failed * 100, $total), $placed),
            null,
            null,
            ['attempts' => $total, 'failed' => $failed, 'placed' => $placed, 'percent_threshold' => $percent, 'min_attempts' => $minAttempts, 'window' => $window, 'mode' => $mode]
        );
    }

    private function isStorefront(AttemptRecord $attempt): bool
    {
        return in_array($attempt->channel, Attempt::STOREFRONT_CHANNELS, true);
    }

    private function data(AttemptRecord $attempt, int $count, int $threshold, int $window, string $mode): array
    {
        return [
            'channel' => $attempt->channel,
            'ip' => $attempt->ip,
            'ip_prefix' => $attempt->ipPrefix,
            'quote_id' => $attempt->quoteId,
            'email_hash' => $attempt->emailHash,
            'email_domain' => $attempt->emailDomain,
            'payment_method' => $attempt->paymentMethod,
            'count' => $count,
            'threshold' => $threshold,
            'window' => $window,
            'mode' => $mode,
        ];
    }
}
