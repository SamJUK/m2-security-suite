<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Controller\Adminhtml\Fraud\Signature;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use Magento\Framework\Exception\LocalizedException;
use Magento\Sales\Api\OrderRepositoryInterface;
use Magento\Sales\Model\Order;
use SamJUK\SecurityFraud\Service\OrderCandidates;
use SamJUK\SecurityFraud\Service\SignatureAdmin;
use SamJUK\SecurityFraud\Service\SignatureValues;

class Save extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityFraud::signatures_manage';

    public function __construct(
        Context $context,
        private readonly SignatureAdmin $admin,
        private readonly OrderCandidates $candidates,
        private readonly OrderRepositoryInterface $orders
    ) {
        parent::__construct($context);
    }

    public function execute(): Redirect
    {
        $request = $this->getRequest();
        $orderId = (int) $request->getParam('order_id');
        $redirect = $this->resultRedirectFactory->create();
        $note = trim((string) $request->getParam('note')) ?: null;

        try {
            if ($orderId > 0) {
                $order = $this->orders->get($orderId);
                $pairs = $this->orderPairs($order, (array) $request->getParam('candidates', []));
                $note ??= (string) __('Flagged from order #%1', $order->getIncrementId());
                $incrementId = (string) $order->getIncrementId();
            } else {
                $type = (string) $request->getParam('type');
                $canonical = in_array($type, SignatureValues::TYPES, true)
                    ? SignatureValues::fromInput($type, (string) $request->getParam('value'))
                    : '';
                if ($canonical === '') {
                    throw new LocalizedException(__('The value could not be read for that type. Check the format shown under the field.'));
                }
                $pairs = [['type' => $type, 'canonical' => $canonical]];
                $incrementId = null;
            }

            $count = $this->admin->add(
                $pairs,
                (int) $request->getParam('expires_days'),
                $note,
                $request->getParam('confirm_domain') === '1',
                $incrementId
            );
            $this->messageManager->addSuccessMessage(__('%1 signature(s) saved.', $count));
        } catch (LocalizedException $e) {
            $this->messageManager->addErrorMessage($e->getMessage());
            return $orderId > 0
                ? $redirect->setPath('*/*/flag', ['order_id' => $orderId])
                : $redirect->setPath('*/*/new');
        }

        return $orderId > 0
            ? $redirect->setPath('sales/order/view', ['order_id' => $orderId])
            : $redirect->setPath('*/*/index');
    }

    private function orderPairs(mixed $order, array $selected): array
    {
        if (!$order instanceof Order) {
            return [];
        }
        $available = $this->candidates->forOrder($order);
        return array_values(array_intersect_key($available, array_flip(array_map('strval', $selected))));
    }
}
