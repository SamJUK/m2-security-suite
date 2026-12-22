<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Controller\Token;

use Magento\Framework\App\Action\HttpGetActionInterface;
use Magento\Framework\Controller\ResultFactory;
use Magento\Framework\Controller\ResultInterface;
use SamJUK\SecurityBase\Service\ClientIp;
use SamJUK\SecurityRatelimit\Model\Config;
use SamJUK\SecurityRatelimit\Service\TokenSigner;

/**
 * Hands the browser a signed JS token that halves its request cost. 404 while disabled.
 */
class Index implements HttpGetActionInterface
{
    public function __construct(
        private readonly Config $config,
        private readonly ResultFactory $resultFactory,
        private readonly TokenSigner $tokenSigner,
        private readonly ClientIp $clientIp
    ) {
    }

    public function execute(): ResultInterface
    {
        if (!$this->config->isEnabled()) {
            return $this->resultFactory->create(ResultFactory::TYPE_FORWARD)->forward('noroute');
        }
        $result = $this->resultFactory->create(ResultFactory::TYPE_JSON);
        $result->setHeader('Cache-Control', 'no-store, private', true);
        $result->setData(['t' => $this->tokenSigner->issue($this->clientIp->get())]);
        return $result;
    }
}
