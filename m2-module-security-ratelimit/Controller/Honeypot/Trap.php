<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Controller\Honeypot;

use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\App\Action\HttpHeadActionInterface;
use Magento\Framework\Controller\Result\Raw;
use Magento\Framework\Controller\Result\RawFactory;
use SamJUK\SecurityRatelimit\Service\Honeypot;

/**
 * Reached only through Router\Honeypot. Looks like any other missing page.
 */
class Trap implements HttpGetActionInterface, HttpHeadActionInterface
{
    public function __construct(
        private readonly Honeypot $honeypot,
        private readonly RawFactory $rawFactory
    ) {
    }

    public function execute(): Raw
    {
        $this->honeypot->spring();
        $result = $this->rawFactory->create();
        $result->setHttpResponseCode(404);
        $result->setHeader('X-Robots-Tag', 'noindex, nofollow', true);
        $result->setHeader('Content-Type', 'text/html; charset=UTF-8', true);
        $result->setContents('<h1>404 Not Found</h1>');
        return $result;
    }
}
