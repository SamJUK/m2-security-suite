<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Block\Adminhtml\Signature;

use Magento\Backend\Block\Template;
use Magento\Backend\Block\Template\Context;
use Magento\Sales\Api\OrderRepositoryInterface;
use Magento\Sales\Model\Order;
use SamJUK\SecurityFraud\Service\OrderCandidates;
use SamJUK\SecurityFraud\Service\SignatureValues;

class Form extends Template
{
    public const DEFAULT_DAYS = 30;

    private const LABELS = [
        SignatureValues::EMAIL_DOMAIN => 'Email domain',
        SignatureValues::ADDRESS => 'Address (street, postcode, country)',
        SignatureValues::PHONE => 'Phone number (digits only)',
        SignatureValues::NAME_ADDRESS => 'Name and address',
    ];

    private ?Order $order = null;
    private bool $orderLoaded = false;

    public function __construct(
        Context $context,
        private readonly OrderRepositoryInterface $orders,
        private readonly OrderCandidates $candidates,
        array $data = []
    ) {
        parent::__construct($context, $data);
    }

    public function getOrder(): ?Order
    {
        if (!$this->orderLoaded) {
            $this->orderLoaded = true;
            $orderId = (int) $this->getRequest()->getParam('order_id');
            try {
                $order = $orderId > 0 ? $this->orders->get($orderId) : null;
                $this->order = $order instanceof Order ? $order : null;
            } catch (\Exception) {
                $this->order = null;
            }
        }
        return $this->order;
    }

    /**
     * @return array<string, array{type: string, label: string, display: string}>
     */
    public function getCandidates(): array
    {
        $order = $this->getOrder();
        if ($order === null) {
            return [];
        }
        $rows = [];
        foreach ($this->candidates->forOrder($order) as $key => $candidate) {
            $rows[$key] = [
                'type' => $candidate['type'],
                'label' => (string) __(self::LABELS[$candidate['type']]) . ($candidate['type'] === SignatureValues::EMAIL_DOMAIN ? '' : ' (' . $candidate['source'] . ')'),
                'display' => str_replace('|', ' | ', $candidate['canonical']),
            ];
        }
        return $rows;
    }

    /**
     * @return array<string, string>
     */
    public function getTypes(): array
    {
        return array_map(fn (string $label): string => (string) __($label), self::LABELS);
    }

    public function getSaveUrl(): string
    {
        return $this->getUrl('samjuk_security/fraud_signature/save');
    }

    public function getBackUrl(): string
    {
        $order = $this->getOrder();
        return $order === null
            ? $this->getUrl('samjuk_security/fraud_signature/index')
            : $this->getUrl('sales/order/view', ['order_id' => $order->getId()]);
    }
}
