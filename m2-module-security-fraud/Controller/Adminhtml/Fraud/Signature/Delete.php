<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Controller\Adminhtml\Fraud\Signature;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use SamJUK\SecurityFraud\Service\SignatureAdmin;

class Delete extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityFraud::signatures_manage';

    public function __construct(
        Context $context,
        private readonly SignatureAdmin $admin
    ) {
        parent::__construct($context);
    }

    public function execute(): Redirect
    {
        if ($this->admin->delete((int) $this->getRequest()->getParam('signature_id'))) {
            $this->messageManager->addSuccessMessage(__('The signature was deleted.'));
        } else {
            $this->messageManager->addErrorMessage(__('This signature no longer exists.'));
        }
        return $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}
