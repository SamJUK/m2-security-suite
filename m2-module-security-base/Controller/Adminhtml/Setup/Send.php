<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Controller\Adminhtml\Setup;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use SamJUK\SecurityBase\Service\Alert\TestDelivery;

class Send extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityBase::test_alert';

    public function __construct(Context $context, private readonly TestDelivery $delivery)
    {
        parent::__construct($context);
    }

    public function execute()
    {
        $code = $this->getRequest()->getPostValue('channel');
        try {
            if (is_string($code) && $this->delivery->send($code)) {
                $this->messageManager->addSuccessMessage(__('Test alert sent. Check receipt at the destination.'));
            } else {
                $this->messageManager->addErrorMessage(__('Choose an enabled channel with a configured destination.'));
            }
        } catch (\Throwable) {
            $this->messageManager->addErrorMessage(__('Test delivery failed. Check the channel settings and try again.'));
        }
        return $this->resultRedirectFactory->create()->setPath('samjuk_security/setup/index');
    }
}
