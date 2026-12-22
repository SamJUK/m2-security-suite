<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Controller\Adminhtml\Events;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\Exception\NoSuchEntityException;
use Magento\Framework\View\Result\PageFactory;
use SamJUK\SecurityBase\Api\SecurityEventRepositoryInterface;
use SamJUK\SecurityBase\Block\Adminhtml\Event\View as ViewBlock;

class View extends Action implements HttpGetActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityBase::events_view';

    public function __construct(
        Context $context,
        private readonly PageFactory $resultPageFactory,
        private readonly SecurityEventRepositoryInterface $eventRepository
    ) {
        parent::__construct($context);
    }

    public function execute()
    {
        try {
            $event = $this->eventRepository->getById((int) $this->getRequest()->getParam('event_id'));
        } catch (NoSuchEntityException) {
            $this->messageManager->addErrorMessage(__('This event no longer exists.'));
            return $this->resultRedirectFactory->create()->setPath('*/*/index');
        }

        $resultPage = $this->resultPageFactory->create();
        $resultPage->setActiveMenu('SamJUK_SecurityBase::events');
        $resultPage->getConfig()->getTitle()->prepend(__('Security Event #%1', $event->getEventId()));

        $block = $resultPage->getLayout()->getBlock('samjuk.security.event.view');
        if ($block instanceof ViewBlock) {
            $block->setEvent($event);
        }

        return $resultPage;
    }
}
