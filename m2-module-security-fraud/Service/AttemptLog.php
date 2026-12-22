<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Service;

use Magento\Quote\Api\CartRepositoryInterface;
use Magento\Quote\Model\Quote;
use Magento\Quote\Model\QuoteIdToMaskedQuoteIdInterface;
use Magento\Sales\Api\Data\OrderInterface;
use SamJUK\SecurityFraud\Model\AttemptRecord;
use SamJUK\SecurityFraud\Model\ResourceModel\Attempt;

/**
 * One row per placement attempt. The placeOrder plugin opens it, and the submit failure or
 * success event later in the same request closes it. Submits that bypass placeOrder
 * (PayPal Express, multishipping, admin) get a row when they finish.
 */
class AttemptLog
{
    /** @var array<int, AttemptRecord> open attempts by quote id */
    private array $open = [];

    public function __construct(
        private readonly Attempt $resource,
        private readonly Identity $identity,
        private readonly RequestContext $context,
        private readonly CartRepositoryInterface $quotes,
        private readonly QuoteIdToMaskedQuoteIdInterface $masks
    ) {
    }

    public function begin(int $quoteId, ?string $paymentMethod): AttemptRecord
    {
        $record = $this->build($this->loadQuote($quoteId), $quoteId, $paymentMethod);
        $record->attemptId = $this->resource->insert($record->toRow());
        return $this->open[$quoteId] = $record;
    }

    public function fail(Quote $quote, ?\Throwable $exception): ?AttemptRecord
    {
        $quoteId = (int) $quote->getId();
        $record = $this->open[$quoteId] ?? null;
        unset($this->open[$quoteId]);
        if ($record === null && !$this->context->isStorefront()) {
            return null;
        }

        $record ??= $this->build($quote, $quoteId, null);
        $record->outcome = Attempt::OUTCOME_FAILED;
        $this->save($record, ['failure_class' => self::describeFailure($exception)]);
        return $record;
    }

    public function block(AttemptRecord $record, string $reason): void
    {
        unset($this->open[(int) $record->quoteId]);
        $record->outcome = Attempt::OUTCOME_BLOCKED;
        $this->save($record, ['failure_class' => mb_substr('blocked: ' . $reason, 0, 200)]);
    }

    public function placed(OrderInterface $order, ?Quote $quote): ?AttemptRecord
    {
        $quoteId = (int) $order->getQuoteId();
        $record = $this->open[$quoteId] ?? null;
        unset($this->open[$quoteId]);

        $record ??= $quote === null ? null : $this->build($quote, $quoteId, $order->getPayment()?->getMethod());
        if ($record === null) {
            return null;
        }
        $record->outcome = Attempt::OUTCOME_PLACED;
        $this->save($record, ['order_increment_id' => (string) $order->getIncrementId()]);
        return $record;
    }

    public static function describeFailure(?\Throwable $exception): string
    {
        if ($exception === null) {
            return 'unknown';
        }
        return mb_substr((new \ReflectionClass($exception))->getShortName(), 0, 200);
    }

    private function save(AttemptRecord $record, array $extra): void
    {
        if ($record->attemptId === null) {
            $record->attemptId = $this->resource->insert($extra + $record->toRow());
            return;
        }
        $this->resource->updateById($record->attemptId, ['outcome' => $record->outcome] + $extra);
    }

    private function build(?Quote $quote, int $quoteId, ?string $paymentMethod): AttemptRecord
    {
        $ip = $this->context->ip();
        $email = $quote?->getCustomerEmail() ?: $quote?->getBillingAddress()?->getEmail();
        $customerId = (int) $quote?->getCustomerId();
        $grandTotal = $quote?->getGrandTotal();

        return new AttemptRecord(
            quoteId: $quoteId > 0 ? $quoteId : null,
            maskedId: $quoteId > 0 && $customerId === 0 ? $this->maskedId($quoteId) : null,
            customerId: $customerId > 0 ? $customerId : null,
            emailHash: $this->identity->emailHash($email),
            emailDomain: Identity::emailDomain($email),
            ip: $ip,
            ipPrefix: Identity::ipPrefix($ip),
            userAgentHash: $this->context->userAgentHash(),
            paymentMethod: mb_substr((string) ($paymentMethod ?: $quote?->getPayment()?->getMethod()), 0, 64) ?: null,
            grandTotal: $grandTotal === null ? null : (float) $grandTotal,
            currency: $quote?->getQuoteCurrencyCode() ?: null,
            channel: $this->context->channel(),
            createdAt: time(),
            ipAttributable: $this->context->isAttributable($ip)
        );
    }

    private function loadQuote(int $quoteId): ?Quote
    {
        try {
            $quote = $this->quotes->get($quoteId);
            return $quote instanceof Quote ? $quote : null;
        } catch (\Throwable) {
            return null;
        }
    }

    private function maskedId(int $quoteId): ?string
    {
        try {
            return $this->masks->execute($quoteId) ?: null;
        } catch (\Throwable) {
            return null;
        }
    }
}
