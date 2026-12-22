<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Plugin\Adminhtml;

use Magento\Framework\AuthorizationInterface;
use Magento\Framework\View\LayoutInterface;
use Magento\Sales\Block\Adminhtml\Order\View;

class OrderViewButton
{
    public function __construct(
        private readonly AuthorizationInterface $authorization
    ) {
    }

    public function beforeSetLayout(View $subject, LayoutInterface $layout): ?array
    {
        $orderId = (int) $subject->getOrderId();
        if ($orderId > 0 && $this->authorization->isAllowed('SamJUK_SecurityFraud::signatures_manage')) {
            $url = $subject->getUrl('samjuk_security/fraud_signature/flag', ['order_id' => $orderId]);
            $subject->addButton('samjuk_fraud_flag', [
                'label' => __('Flag for Fraud'),
                'onclick' => sprintf("setLocation('%s')", $subject->escapeJs($url)),
            ]);
        }
        return null;
    }
}
