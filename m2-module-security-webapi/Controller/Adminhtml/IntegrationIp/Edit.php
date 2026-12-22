<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Controller\Adminhtml\IntegrationIp;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\Controller\ResultInterface;
use Magento\Framework\View\Result\PageFactory;
use SamJUK\SecurityWebapi\Model\IntegrationAllowedIpFactory;
use SamJUK\SecurityWebapi\Model\ResourceModel\IntegrationAllowedIp as Resource;

class Edit extends Action implements HttpGetActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityWebapi::integration_ips';

    public function __construct(
        Context $context,
        private readonly PageFactory $pageFactory,
        private readonly IntegrationAllowedIpFactory $modelFactory,
        private readonly Resource $resource
    ) {
        parent::__construct($context);
    }

    public function execute(): ResultInterface
    {
        $ruleId = (int) $this->getRequest()->getParam('rule_id');
        if ($ruleId) {
            $model = $this->modelFactory->create();
            $this->resource->load($model, $ruleId);
            if (!$model->getId()) {
                $this->messageManager->addErrorMessage(__('This rule no longer exists.'));
                return $this->resultRedirectFactory->create()->setPath('*/*/');
            }
        }

        $page = $this->pageFactory->create();
        $page->setActiveMenu('SamJUK_SecurityWebapi::integration_ips');
        $page->getConfig()->getTitle()->prepend($ruleId ? __('Edit Allowlist Rule') : __('New Allowlist Rule'));
        return $page;
    }
}
