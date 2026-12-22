<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Service;

use Magento\Framework\App\RequestInterface;
use SamJUK\SecurityBase\Model\IpAddress;

/**
 * One bucket per IP, and one per /24 (IPv4) or /48 (IPv6) with eight times the budget so a
 * botnet spread across a subnet still meets a limit. A valid signed JS token halves the cost;
 * nothing is ever surcharged, so API and headless clients pay the listed cost.
 */
class IdentityResolver
{
    public const NETWORK_BUDGET_MULTIPLIER = 8.0;
    public const JS_TOKEN_DISCOUNT = 0.5;

    public function __construct(
        private readonly TokenSigner $tokenSigner
    ) {
    }

    /**
     * @return array{buckets: array<string, float>, cost_multiplier: float, has_js_token: bool}
     */
    public function resolve(RequestInterface $request, string $ip): array
    {
        $buckets = ['ip:' . $ip => 1.0];
        $prefix = IpAddress::isIpv6($ip) ? 48 : 24;
        if (($network = IpAddress::network($ip, $prefix)) !== null) {
            $buckets['net:' . $network] = self::NETWORK_BUDGET_MULTIPLIER;
        }

        $token = method_exists($request, 'getCookie') ? $request->getCookie($this->tokenSigner->cookieName(), null) : null;
        $hasToken = $this->tokenSigner->verify(is_string($token) ? $token : null, $ip);

        return [
            'buckets' => $buckets,
            'cost_multiplier' => $hasToken ? self::JS_TOKEN_DISCOUNT : 1.0,
            'has_js_token' => $hasToken,
        ];
    }
}
