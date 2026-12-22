<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Service;

use Magento\Framework\App\Request\Http;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Url;

/**
 * The name a request is charged under. Storefront: frontname/controller/action as the router
 * resolved it (the router matches controller and action case-insensitively, so the key is lower
 * cased too). REST and GraphQL: the path, lower cased, with the REST store code removed.
 */
class RouteKey
{
    public static function forAction(RequestInterface $request): string
    {
        // URL rewrites reach validation as a Forward, before the standard router sets the action.
        if (!$request->getModuleName()
            && $request instanceof Http
            && $request->getAlias(Url::REWRITE_REQUEST_PATH_ALIAS) !== null
        ) {
            $parts = explode('/', trim((string) $request->getPathInfo(), '/'), 4);
            return strtolower(implode('/', [$parts[0], $parts[1] ?? 'index', $parts[2] ?? 'index']));
        }

        return strtolower(implode('/', [
            (string) $request->getModuleName(),
            (string) $request->getControllerName(),
            (string) $request->getActionName(),
        ]));
    }

    public static function forPath(string $pathInfo): string
    {
        $segments = array_values(array_filter(explode('/', strtolower($pathInfo)), fn ($segment) => $segment !== ''));
        if (($segments[0] ?? '') === 'rest' && isset($segments[1]) && !preg_match('~^v\d+$~', $segments[1])) {
            array_splice($segments, 1, 1);
        }
        return implode('/', $segments);
    }
}
