<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Controller\Adminhtml\Setup;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\RawFactory;
use SamJUK\SecurityBase\Service\SelfWatch\Operations;

class Download extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityBase::diagnostics';

    public function __construct(
        Context $context,
        private readonly RawFactory $rawFactory,
        private readonly Operations $operations
    ) {
        parent::__construct($context);
    }

    public function execute()
    {
        return $this->rawFactory->create()
            ->setHeader('Content-Type', 'application/json', true)
            ->setHeader('Cache-Control', 'private, no-store', true)
            ->setHeader('Content-Disposition', 'attachment; filename="security-suite.json"', true)
            ->setContents(json_encode($this->operations->report(), JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR));
    }
}
