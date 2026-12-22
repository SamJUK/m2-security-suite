<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Model;

class AttemptRecord
{
    public ?int $attemptId = null;
    public string $outcome = 'attempted';

    public function __construct(
        public readonly ?int $quoteId,
        public readonly ?string $maskedId,
        public readonly ?int $customerId,
        public readonly ?string $emailHash,
        public readonly ?string $emailDomain,
        public readonly string $ip,
        public readonly string $ipPrefix,
        public readonly ?string $userAgentHash,
        public readonly ?string $paymentMethod,
        public readonly ?float $grandTotal,
        public readonly ?string $currency,
        public readonly string $channel,
        public readonly int $createdAt,
        public readonly bool $ipAttributable
    ) {
    }

    public function toRow(): array
    {
        return [
            'quote_id' => $this->quoteId,
            'masked_id' => $this->maskedId,
            'customer_id' => $this->customerId,
            'is_guest' => $this->customerId === null ? 1 : 0,
            'email_hash' => $this->emailHash,
            'email_domain' => $this->emailDomain,
            'ip' => $this->ip,
            'ip_prefix' => $this->ipPrefix,
            'user_agent_hash' => $this->userAgentHash,
            'payment_method' => $this->paymentMethod,
            'grand_total' => $this->grandTotal,
            'currency' => $this->currency,
            'outcome' => $this->outcome,
            'channel' => $this->channel,
            'created_at' => gmdate('Y-m-d H:i:s', $this->createdAt),
        ];
    }
}
