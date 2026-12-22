<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Service;

use Magento\Framework\Exception\NoSuchEntityException;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityFraud\Model\Config;

/**
 * Distinct invalid coupon codes per IP per window. Codes are kept only as a truncated HMAC in
 * the cache, never in plain text. Block answers every further code from the IP with core's
 * "isn't valid" message until the window ends, so a guesser cannot tell a hit from a miss.
 */
class CouponGuard
{
    public const EVENT = 'fraud.coupon.guessing';
    public const INVALID_MESSAGE = "The coupon code isn't valid. Verify the code and try again.";

    public function __construct(
        private readonly Config $config,
        private readonly Counter $counter,
        private readonly AlertThrottle $throttle,
        private readonly Trips $trips,
        private readonly Identity $identity,
        private readonly EventLogger $events,
        private readonly RequestContext $context,
        private readonly Guard $guard
    ) {
    }

    public static function isInvalidCodeFailure(\Throwable $exception): bool
    {
        return $exception instanceof NoSuchEntityException && $exception->getRawMessage() === self::INVALID_MESSAGE;
    }

    public static function codeMatches(string $attempted, ?string $applied): bool
    {
        return $attempted === trim((string) $applied);
    }

    public function isBlocked(): bool
    {
        return (bool) $this->guard->run(function (): bool {
            $rule = $this->config->rule(self::EVENT);
            $ip = $this->context->ip();
            if ($rule['mode'] !== Config::MODE_BLOCK || !$this->context->isAttributable($ip) || $this->context->isAllowlisted($ip)) {
                return false;
            }
            $trippedAt = $this->trips->forSubject(Trips::IP, $ip)[self::EVENT] ?? null;
            return $trippedAt !== null && time() - $trippedAt < $rule['window'];
        }, 'checking a coupon block', false);
    }

    public function recordInvalid(string $code): void
    {
        $this->guard->run(function () use ($code): void {
            $rule = $this->config->rule(self::EVENT);
            $ip = $this->context->ip();
            if ($rule['mode'] === Config::MODE_OFF || !$this->context->isStorefront() || !$this->context->isAttributable($ip)) {
                return;
            }
            $now = time();
            $codeHash = substr($this->identity->hmac('coupon:' . strtolower(trim($code))), 0, 16);
            $count = $this->counter->addDistinct('coupon.' . $ip, $codeHash, $rule['window'], $now, $rule['threshold']);
            $claim = self::EVENT . '.' . $ip;
            if ($count < $rule['threshold'] || $this->throttle->isClaimed($claim)) {
                return;
            }

            $this->throttle->claim($claim, $rule['window']);
            $this->trips->record(Trips::IP, $ip, self::EVENT, $now, max($rule['window'], $this->config->getHoldLookback()));
            $this->events->log(
                Severity::MEDIUM,
                self::EVENT,
                sprintf('%d different invalid coupon codes from %s in %d seconds', $count, $ip, $rule['window']),
                'ip',
                $ip,
                ['ip' => $ip, 'channel' => $this->context->channel(), 'count' => $count, 'threshold' => $rule['threshold'], 'window' => $rule['window'], 'mode' => $rule['mode']]
            );
        }, 'counting an invalid coupon');
    }
}
