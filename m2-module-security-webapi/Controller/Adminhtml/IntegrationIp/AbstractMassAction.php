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
use Magento\Ui\Component\MassAction\Filter;
use SamJUK\SecurityWebapi\Model\IntegrationAllowedIp;
use SamJUK\SecurityWebapi\Model\ResourceModel\IntegrationAllowedIp as Resource;
use SamJUK\SecurityWebapi\Model\ResourceModel\IntegrationAllowedIp\CollectionFactory;

abstract class AbstractMassAction extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityWebapi::integration_ips';

    public function __construct(
        Context $context,
        private readonly Filter $filter,
        private readonly CollectionFactory $collectionFactory,
        protected readonly Resource $resource
    ) {
        parent::__construct($context);
    }

    abstract protected function apply(IntegrationAllowedIp $rule): void;

    public function execute(): Redirect
    {
        $count = 0;
        foreach ($this->filter->getCollection($this->collectionFactory->create()) as $rule) {
            try {
                $this->apply($rule);
                $count++;
            } catch (LocalizedException $e) {
                $this->messageManager->addErrorMessage(__('Rule #%1: %2', $rule->getId(), $e->getMessage()));
            }
        }
        $this->messageManager->addSuccessMessage(__('%1 rule(s) updated.', $count));
        return $this->resultRedirectFactory->create()->setPath('*/*/');
    }
}
