<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Controller\Adminhtml\Integrity\Drift;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use Magento\Framework\Exception\LocalizedException;
use SamJUK\SecurityIntegrity\Service\DriftAcknowledger;

class Acknowledge extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityIntegrity::acknowledge';

    public function __construct(
        Context $context,
        private readonly DriftAcknowledger $acknowledger
    ) {
        parent::__construct($context);
    }

    public function execute(): Redirect
    {
        $driftId = (int) $this->getRequest()->getParam('drift_id');
        $redirect = $this->resultRedirectFactory->create()->setPath('*/*/view', ['drift_id' => $driftId]);

        $user = $this->_auth->getUser();
        $by = sprintf('admin:%s (#%d)', $user ? $user->getUserName() : '?', $user ? (int) $user->getId() : 0);
        try {
            $closed = $this->acknowledger->acknowledge($driftId, (string) $this->getRequest()->getParam('note'), $by);
            $this->messageManager->addSuccessMessage(__('Acknowledged. %1 open drift(s) closed.', $closed));
        } catch (LocalizedException $e) {
            $this->messageManager->addErrorMessage($e->getMessage());
        }

        return $redirect;
    }
}
