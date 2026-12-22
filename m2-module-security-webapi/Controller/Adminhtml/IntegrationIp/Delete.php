<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Controller\Adminhtml\IntegrationIp;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use SamJUK\SecurityWebapi\Model\IntegrationAllowedIpFactory;
use SamJUK\SecurityWebapi\Model\ResourceModel\IntegrationAllowedIp as Resource;

class Delete extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityWebapi::integration_ips';

    public function __construct(
        Context $context,
        private readonly IntegrationAllowedIpFactory $modelFactory,
        private readonly Resource $resource
    ) {
        parent::__construct($context);
    }

    public function execute(): Redirect
    {
        $model = $this->modelFactory->create();
        $this->resource->load($model, (int) $this->getRequest()->getParam('rule_id'));
        if ($model->getId()) {
            $this->resource->delete($model);
            $this->messageManager->addSuccessMessage(__('The rule has been deleted.'));
        } else {
            $this->messageManager->addErrorMessage(__('This rule no longer exists.'));
        }
        return $this->resultRedirectFactory->create()->setPath('*/*/');
    }
}
