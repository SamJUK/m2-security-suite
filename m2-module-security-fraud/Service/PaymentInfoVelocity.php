<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Service;

use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityFraud\Model\Config;

/**
 * Card testers using PSPs that tokenise in the browser save payment details many times per
 * cart. Counted in the cache, per IP and per quote, and never blocks.
 */
class PaymentInfoVelocity
{
    public const EVENT = 'fraud.payment_info.velocity';

    public function __construct(
        private readonly Config $config,
        private readonly Counter $counter,
        private readonly AlertThrottle $throttle,
        private readonly Trips $trips,
        private readonly EventLogger $events,
        private readonly RequestContext $context,
        private readonly Guard $guard
    ) {
    }

    public function record(int $quoteId): void
    {
        $this->guard->run(function () use ($quoteId): void {
            $rule = $this->config->rule(self::EVENT);
            if ($rule['mode'] === Config::MODE_OFF || !$this->context->isStorefront()) {
                return;
            }
            $now = time();
            $ip = $this->context->ip();
            if ($this->context->isAttributable($ip)) {
                $this->check(Trips::IP, $ip, $rule, $now, ['ip' => $ip, 'quote_id' => $quoteId]);
            }
            if ($quoteId > 0) {
                $this->check(Trips::QUOTE, (string) $quoteId, $rule, $now, ['ip' => $ip, 'quote_id' => $quoteId]);
            }
        }, 'counting a payment save');
    }

    private function check(string $entityType, string $key, array $rule, int $now, array $data): void
    {
        $count = $this->counter->increment('payinfo.' . $entityType . '.' . $key, $rule['window'], $now);
        $claim = self::EVENT . '.' . $entityType . '.' . $key;
        if ($count < $rule['threshold'] || $this->throttle->isClaimed($claim)) {
            return;
        }
        $this->throttle->claim($claim, $rule['window']);
        $this->trips->record($entityType, $key, self::EVENT, $now, max($rule['window'], $this->config->getHoldLookback()));
        $this->events->log(
            Severity::MEDIUM,
            self::EVENT,
            sprintf('%d payment saves for %s %s within %d seconds', $count, $entityType, $key, $rule['window']),
            $entityType,
            $key,
            $data + ['count' => $count, 'threshold' => $rule['threshold'], 'window' => $rule['window'], 'channel' => $this->context->channel()]
        );
    }
}
