<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Service;

use Magento\Quote\Api\CartRepositoryInterface;
use SamJUK\SecurityFraud\Model\AttemptRecord;
use SamJUK\SecurityFraud\Model\Config;

/**
 * Refuses a placement when a detector in Block mode tripped for its IP, email or cart within
 * the block time. Checked before payment, so nothing is ever cancelled after the fact.
 */
class Gate
{
    public const ORDER_RULES = [
        Trips::IP => ['fraud.cardtest.ip', 'fraud.velocity.ip', 'fraud.velocity.emails'],
        Trips::EMAIL => ['fraud.cardtest.email'],
        Trips::QUOTE => ['fraud.cardtest.quote'],
    ];

    public function __construct(
        private readonly Config $config,
        private readonly Trips $trips,
        private readonly RequestContext $context,
        private readonly CartRepositoryInterface $quotes
    ) {
    }

    public function refusal(AttemptRecord $attempt): ?string
    {
        $subjects = [
            Trips::IP => $attempt->ipAttributable && !$this->context->isAllowlisted($attempt->ip) ? $attempt->ip : null,
            Trips::EMAIL => $attempt->emailHash,
            Trips::QUOTE => $attempt->quoteId === null ? null : (string) $attempt->quoteId,
        ];
        $blockTtl = $this->config->getBlockTtl();

        foreach ($subjects as $type => $value) {
            if ($value === null) {
                continue;
            }
            foreach ($this->trips->forSubject($type, $value) as $eventType => $trippedAt) {
                if (in_array($eventType, self::ORDER_RULES[$type], true)
                    && $attempt->createdAt - $trippedAt < $blockTtl
                    && $this->config->rule($eventType)['mode'] === Config::MODE_BLOCK
                ) {
                    return $eventType;
                }
            }
        }
        return null;
    }

    public function deactivateQuote(?int $quoteId): void
    {
        if ($quoteId === null || !$this->config->isDeactivateQuoteOnBlock()) {
            return;
        }
        $quote = $this->quotes->get($quoteId);
        $quote->setIsActive(false);
        $this->quotes->save($quote);
    }
}
