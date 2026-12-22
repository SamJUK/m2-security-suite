<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Controller\Adminhtml\Integrity\Drift;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Magento\Framework\View\Result\PageFactory;
use SamJUK\SecurityIntegrity\Service\DriftStore;

class View extends Action implements HttpGetActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityIntegrity::view';

    public function __construct(
        Context $context,
        private readonly PageFactory $pageFactory,
        private readonly DriftStore $drifts
    ) {
        parent::__construct($context);
    }

    public function execute(): ResultInterface
    {
        $driftId = (int) $this->getRequest()->getParam('drift_id');
        if (!$this->drifts->get($driftId)) {
            $this->messageManager->addErrorMessage(__('Drift #%1 does not exist.', $driftId));
            return $this->resultRedirectFactory->create()->setPath('*/*/');
        }

        $page = $this->pageFactory->create();
        $page->setActiveMenu('SamJUK_SecurityIntegrity::drift');
        $page->getConfig()->getTitle()->prepend(__('Integrity Drift #%1', $driftId));
        return $page;
    }
}
