<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Plugin;

use Magento\Framework\App\FrontControllerInterface;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\App\Response\Http;
use Magento\Framework\App\State;
use SamJUK\SecurityRatelimit\Service\Limiter;
use SamJUK\SecurityRatelimit\Service\RouteKey;

/**
 * REST and GraphQL have no storefront router, so they are charged by path.
 */
class FrontControllerPlugin
{
    public function __construct(
        private readonly Limiter $limiter,
        private readonly State $appState,
        private readonly Http $response
    ) {
    }

    public function aroundDispatch(FrontControllerInterface $subject, callable $proceed, RequestInterface $request)
    {
        $pathInfo = method_exists($request, 'getPathInfo') ? (string) $request->getPathInfo() : '';
        $verdict = $this->limiter->check($request, RouteKey::forPath($pathInfo), $this->appState->getAreaCode());
        if ($verdict !== null && $verdict['enforced']) {
            $this->limiter->response($verdict)->renderResult($this->response);
            return $this->response;
        }
        return $proceed($request);
    }
}
