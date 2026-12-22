<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Router;

use Magento\Framework\App\ActionFactory;
use Magento\Framework\App\ActionInterface;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\App\RouterInterface;
use SamJUK\SecurityRatelimit\Controller\Honeypot\Trap;
use SamJUK\SecurityRatelimit\Model\Config;

/**
 * Serves the per-install random path from config, so there is no fixed frontName to fingerprint.
 */
class Honeypot implements RouterInterface
{
    public function __construct(
        private readonly Config $config,
        private readonly ActionFactory $actionFactory
    ) {
    }

    public function match(RequestInterface $request): ?ActionInterface
    {
        if (!$this->config->isHoneypotEnabled()) {
            return null;
        }
        $slug = $this->config->getHoneypotSlug();
        if ($slug === '' || strtolower(trim((string) $request->getPathInfo(), '/')) !== $slug) {
            return null;
        }
        $request->setModuleName('srl')->setControllerName('honeypot')->setActionName('trap');
        if (method_exists($request, 'setRouteName')) {
            $request->setRouteName('samjuk_security_ratelimit');
        }
        return $this->actionFactory->create(Trap::class);
    }
}
