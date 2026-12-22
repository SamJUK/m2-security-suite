<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Plugin;

use Magento\Framework\App\ActionInterface;
use Magento\Framework\App\Area;
use Magento\Framework\App\Request\CompositeValidator;
use Magento\Framework\App\Request\InvalidRequestException;
use Magento\Framework\App\RequestInterface;
use SamJUK\SecurityRatelimit\Service\Limiter;
use SamJUK\SecurityRatelimit\Service\RouteKey;

/**
 * Storefront requests are charged once routed, before CSRF and method checks: FrontController
 * validates each request once and renders the exception's result in place of the action.
 */
class RequestValidatorPlugin
{
    public function __construct(
        private readonly Limiter $limiter
    ) {
    }

    public function beforeValidate(CompositeValidator $subject, RequestInterface $request, ActionInterface $action): void
    {
        $verdict = $this->limiter->check($request, RouteKey::forAction($request), Area::AREA_FRONTEND);
        if ($verdict !== null && $verdict['enforced']) {
            throw new InvalidRequestException($this->limiter->response($verdict));
        }
    }
}
