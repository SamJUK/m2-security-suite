<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Service;

use Magento\Framework\App\Area;
use Magento\Framework\App\State;
use Magento\Framework\HTTP\Header;
use SamJUK\SecurityBase\Service\Allowlist;
use SamJUK\SecurityBase\Service\ClientIp;
use SamJUK\SecurityFraud\Model\ResourceModel\Attempt;

class RequestContext
{
    public function __construct(
        private readonly ClientIp $clientIp,
        private readonly Allowlist $allowlist,
        private readonly State $appState,
        private readonly Header $httpHeader
    ) {
    }

    public function ip(): string
    {
        return $this->clientIp->get();
    }

    /**
     * False when the address says nothing about the client: unresolved, or a trusted proxy
     * (the forwarded header was missing). Per-IP counting skips those.
     */
    public function isAttributable(string $ip): bool
    {
        return $ip !== ClientIp::UNKNOWN && !$this->clientIp->isTrustedProxy($ip);
    }

    /**
     * Loopback, private ranges, trusted proxies, admin IPs and the base allowlist are never refused.
     */
    public function isAllowlisted(string $ip): bool
    {
        return $this->allowlist->staticMatch($ip) !== null;
    }

    public function userAgentHash(): ?string
    {
        $userAgent = (string) $this->httpHeader->getHttpUserAgent();
        return $userAgent === '' ? null : hash('sha256', $userAgent);
    }

    public function channel(): string
    {
        try {
            $area = (string) $this->appState->getAreaCode();
        } catch (\Throwable) {
            $area = '';
        }

        return match ($area) {
            Area::AREA_FRONTEND => Attempt::CHANNEL_WEB,
            Area::AREA_WEBAPI_REST => Attempt::CHANNEL_REST,
            Area::AREA_WEBAPI_SOAP => Attempt::CHANNEL_SOAP,
            Area::AREA_GRAPHQL => Attempt::CHANNEL_GRAPHQL,
            Area::AREA_ADMINHTML => Attempt::CHANNEL_ADMIN,
            default => Attempt::CHANNEL_CLI,
        };
    }

    public function isStorefront(): bool
    {
        return in_array($this->channel(), Attempt::STOREFRONT_CHANNELS, true);
    }
}
