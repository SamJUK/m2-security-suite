<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Controller\Adminhtml\Blocklist;

use Magento\Backend\App\Action;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Backend\App\Action\Context;
use SamJUK\SecurityBase\Api\BlocklistRepositoryInterface;

class Delete extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityBase::blocklist_manage';

    public function __construct(
        Context $context,
        private readonly BlocklistRepositoryInterface $blocklistRepository
    ) {
        parent::__construct($context);
    }

    public function execute()
    {
        $id = (int) $this->getRequest()->getParam('blocklist_id');
        $redirect = $this->resultRedirectFactory->create();

        if ($id) {
            try {
                $this->blocklistRepository->deleteById($id);
                $this->messageManager->addSuccessMessage(__('The blocklist entry has been deleted.'));
            } catch (\Exception $e) {
                $this->messageManager->addErrorMessage(__('Error deleting entry: %1', $e->getMessage()));
            }
        }

        return $redirect->setPath('*/*/index');
    }
}
