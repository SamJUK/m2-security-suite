<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Controller\Adminhtml\Csp;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use SamJUK\SecurityCsp\Service\Inventory;

class Approve extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityCsp::inventory';

    public function __construct(
        Context $context,
        private readonly Inventory $inventory
    ) {
        parent::__construct($context);
    }

    public function execute(): Redirect
    {
        $request = $this->getRequest();
        $user = (string) $this->_auth->getUser()?->getUserName();
        $id = (int) $request->getParam('id');
        $justification = (string) $request->getParam('justification');
        try {
            $approved = $request->getParam('type') === 'baseline'
                ? $this->inventory->approveBaseline($id, $justification, $user)
                : $this->inventory->approveScript($id, $justification, $user);
            $approved
                ? $this->messageManager->addSuccessMessage(__('Approved.'))
                : $this->messageManager->addErrorMessage(__('That item no longer exists or has been removed from the page.'));
        } catch (\InvalidArgumentException $e) {
            $this->messageManager->addErrorMessage($e->getMessage());
        }
        return $this->resultRedirectFactory->create()->setPath('*/*/inventory');
    }
}
