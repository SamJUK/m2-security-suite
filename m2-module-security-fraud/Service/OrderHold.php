<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Service;

use Magento\Sales\Api\Data\OrderInterface;
use Magento\Sales\Api\OrderRepositoryInterface;
use Magento\Sales\Model\Order;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityFraud\Model\AttemptRecord;
use SamJUK\SecurityFraud\Model\Config;
use SamJUK\SecurityFraud\Model\ResourceModel\Attempt;

/**
 * Opt-in. Runs after the order is saved, so the customer has their order number and the
 * payment has been authorised: holding is the most this does. Release is core's Unhold.
 */
class OrderHold
{
    public const EVENT = 'fraud.order.held';

    public function __construct(
        private readonly Config $config,
        private readonly Trips $trips,
        private readonly RequestContext $context,
        private readonly OrderRepositoryInterface $orders,
        private readonly EventLogger $events
    ) {
    }

    public function apply(OrderInterface $order, AttemptRecord $attempt): void
    {
        if (!$this->config->isHoldFlaggedOrders()
            || !in_array($attempt->channel, Attempt::STOREFRONT_CHANNELS, true)
            || !$order instanceof Order
        ) {
            return;
        }
        $reasons = $this->reasons($attempt);
        if ($reasons === [] || !$order->canHold()) {
            return;
        }

        $order->hold();
        $order->addCommentToStatusHistory(
            __('Held by the security suite. Detectors that flagged this checkout in the last hour: %1. Review, then Unhold or Cancel.', implode(', ', $reasons))
        );
        $this->orders->save($order);

        $this->events->log(
            Severity::HIGH,
            self::EVENT,
            sprintf('Order %s held: %s', $order->getIncrementId(), implode(', ', $reasons)),
            'order',
            (string) $order->getIncrementId(),
            ['order_id' => (int) $order->getEntityId(), 'reasons' => $reasons, 'ip' => $attempt->ip, 'quote_id' => $attempt->quoteId, 'channel' => $attempt->channel]
        );
    }

    /**
     * @return string[] "event type (subject)" for every trip within the lookback
     */
    public function reasons(AttemptRecord $attempt): array
    {
        $subjects = [
            Trips::IP => $attempt->ipAttributable && !$this->context->isAllowlisted($attempt->ip) ? $attempt->ip : null,
            Trips::EMAIL => $attempt->emailHash,
            Trips::QUOTE => $attempt->quoteId === null ? null : (string) $attempt->quoteId,
        ];
        $lookback = $this->config->getHoldLookback();
        $reasons = [];
        foreach ($subjects as $type => $value) {
            if ($value === null) {
                continue;
            }
            foreach ($this->trips->forSubject($type, $value) as $eventType => $trippedAt) {
                if ($attempt->createdAt - $trippedAt < $lookback) {
                    $reasons[] = sprintf('%s (%s)', $eventType, $type);
                }
            }
        }
        return array_values(array_unique($reasons));
    }
}
