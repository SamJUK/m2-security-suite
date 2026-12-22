<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Helper;

use SamJUK\SecurityBase\Model\IpAddress;
use SamJUK\SecurityBase\Service\ClientIp;

class IpHelper
{
    public function __construct(
        private readonly ClientIp $clientIp
    ) {
    }

    /**
     * Canonical client IP from the suite's trusted-proxy resolver. Never empty: '0.0.0.0' when unknown.
     */
    public function getClientIp(): string
    {
        return $this->clientIp->get();
    }

    public function isIpv4(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
    }

    public function isIpv6(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
    }

    public function inCidr(string $ip, string $cidr): bool
    {
        return IpAddress::inCidr($ip, $cidr);
    }

    public function isPrivateOrReserved(string $ip): bool
    {
        return IpAddress::isPrivateOrReserved($ip);
    }
}
