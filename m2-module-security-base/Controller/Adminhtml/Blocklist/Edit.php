<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Controller\Adminhtml\Blocklist;

use Magento\Backend\App\Action;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Backend\App\Action\Context;
use Magento\Framework\View\Result\PageFactory;
use SamJUK\SecurityBase\Api\BlocklistRepositoryInterface;

class Edit extends Action implements HttpGetActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityBase::blocklist_manage';

    public function __construct(
        Context $context,
        private readonly PageFactory $resultPageFactory,
        private readonly BlocklistRepositoryInterface $blocklistRepository
    ) {
        parent::__construct($context);
    }

    public function execute()
    {
        $id = (int) $this->getRequest()->getParam('blocklist_id');

        if ($id) {
            try {
                $this->blocklistRepository->getById($id);
            } catch (\Exception $e) {
                $this->messageManager->addErrorMessage(__('This entry no longer exists.'));
                return $this->resultRedirectFactory->create()->setPath('*/*/index');
            }
        }

        $resultPage = $this->resultPageFactory->create();
        $resultPage->setActiveMenu('SamJUK_SecurityBase::blocklist_manage');
        $resultPage->getConfig()->getTitle()->prepend(
            $id ? __('Edit Blocklist Entry #%1', $id) : __('New Blocklist Entry')
        );

        return $resultPage;
    }
}
