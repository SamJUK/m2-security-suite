<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Service;

use Magento\Framework\HTTP\PhpEnvironment\Request as HttpRequest;
use SamJUK\SecurityWebapi\Model\Inspector\InspectionRequest;

class InspectionRequestFactory
{
    private const HEADERS = ['Store', 'Content-Currency', 'User-Agent', 'Referer', 'X-Forwarded-Host'];

    public function create(HttpRequest $request, bool $anonymous): InspectionRequest
    {
        $headers = [];
        foreach (self::HEADERS as $name) {
            $value = $request->getHeader($name);
            if (is_string($value) && $value !== '') {
                $headers[$name] = $value;
            }
        }

        return new InspectionRequest(
            (string) $request->getMethod(),
            (string) $request->getPathInfo(),
            (string) $request->getContent(),
            (string) $request->getHeader('Content-Type'),
            (string) $request->getServer('QUERY_STRING'),
            $headers,
            $anonymous
        );
    }
}
