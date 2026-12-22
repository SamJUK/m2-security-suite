<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Block\Adminhtml;

use Magento\Backend\Block\Template;
use Magento\Backend\Block\Template\Context;
use SamJUK\SecurityCsp\Model\ResourceModel\Origin;

class Origins extends Template
{
    public function __construct(
        Context $context,
        private readonly Origin $origins,
        array $data = []
    ) {
        parent::__construct($context, $data);
    }

    public function getOrigins(): array
    {
        return $this->origins->getList();
    }

    public function getSamples(int $originId): array
    {
        return $this->origins->getSamples($originId, 3);
    }

    public function canAcknowledge(): bool
    {
        return $this->_authorization->isAllowed('SamJUK_SecurityCsp::acknowledge');
    }

    public function getAcknowledgeUrl(): string
    {
        return $this->getUrl('samjuk_security/csp/acknowledge');
    }

    public function getReportUri(): string
    {
        return $this->_storeManager->getDefaultStoreView()->getBaseUrl() . 'security_csp/report/index';
    }
}
