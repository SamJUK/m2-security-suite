<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Controller\Adminhtml\IntegrationIp;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use Magento\Framework\Exception\LocalizedException;
use SamJUK\SecurityWebapi\Model\IntegrationAllowedIpFactory;
use SamJUK\SecurityWebapi\Model\ResourceModel\IntegrationAllowedIp as Resource;

class Save extends Action implements HttpPostActionInterface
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
        $redirect = $this->resultRedirectFactory->create();
        $data = (array) $this->getRequest()->getPostValue();
        $ruleId = (int) ($data['rule_id'] ?? 0);

        $model = $this->modelFactory->create();
        if ($ruleId) {
            $this->resource->load($model, $ruleId);
            if (!$model->getId()) {
                $this->messageManager->addErrorMessage(__('This rule no longer exists.'));
                return $redirect->setPath('*/*/');
            }
        }

        $model->addData([
            'integration_id' => $data['integration_id'] ?? null,
            'ip_cidr' => (string) ($data['ip_cidr'] ?? ''),
            'description' => ($data['description'] ?? '') !== '' ? (string) $data['description'] : null,
            'is_active' => (int) (bool) ($data['is_active'] ?? 1),
        ]);

        try {
            $this->resource->save($model);
            $this->messageManager->addSuccessMessage(__('The rule has been saved.'));
        } catch (LocalizedException $e) {
            $this->messageManager->addErrorMessage($e->getMessage());
            return $redirect->setPath('*/*/edit', $ruleId ? ['rule_id' => $ruleId] : []);
        }

        if ($this->getRequest()->getParam('back') === 'edit') {
            return $redirect->setPath('*/*/edit', ['rule_id' => $model->getId()]);
        }
        return $redirect->setPath('*/*/');
    }
}
