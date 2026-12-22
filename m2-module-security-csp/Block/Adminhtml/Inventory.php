<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Block\Adminhtml;

use Magento\Backend\Block\Template;
use Magento\Backend\Block\Template\Context;
use SamJUK\SecurityCsp\Model\ResourceModel\PageBaseline;
use SamJUK\SecurityCsp\Model\ResourceModel\Script;

class Inventory extends Template
{
    public function __construct(
        Context $context,
        private readonly Script $scripts,
        private readonly PageBaseline $baseline,
        array $data = []
    ) {
        parent::__construct($context, $data);
    }

    public function getScripts(): array
    {
        return $this->scripts->getList();
    }

    public function getOtherItems(): array
    {
        return $this->baseline->getList(PageBaseline::DIRECT_APPROVAL_KINDS);
    }

    public function getApproveUrl(): string
    {
        return $this->getUrl('samjuk_security/csp/approve');
    }
}
