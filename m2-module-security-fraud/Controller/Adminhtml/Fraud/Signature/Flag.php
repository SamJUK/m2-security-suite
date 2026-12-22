<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Controller\Adminhtml\Fraud\Signature;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Magento\Framework\View\Result\PageFactory;
use Magento\Sales\Api\OrderRepositoryInterface;

class Flag extends Action implements HttpGetActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityFraud::signatures_manage';

    public function __construct(
        Context $context,
        private readonly PageFactory $pageFactory,
        private readonly OrderRepositoryInterface $orders
    ) {
        parent::__construct($context);
    }

    public function execute(): ResultInterface
    {
        try {
            $order = $this->orders->get((int) $this->getRequest()->getParam('order_id'));
        } catch (\Exception) {
            $this->messageManager->addErrorMessage(__('This order no longer exists.'));
            return $this->resultRedirectFactory->create()->setPath('sales/order/index');
        }

        $page = $this->pageFactory->create();
        $page->setActiveMenu('Magento_Sales::sales_order');
        $page->getConfig()->getTitle()->prepend(__('Flag Order #%1 for Fraud', $order->getIncrementId()));
        return $page;
    }
}
