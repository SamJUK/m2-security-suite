<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Service;

use Magento\Framework\App\Area;
use Magento\Framework\App\State;
use Magento\Framework\HTTP\Header;
use SamJUK\SecurityBase\Service\ClientIp;

/**
 * Where the current attempt came from. Shared per request: the customer token plugin marks
 * the token call so the authenticate plugin can tell the token endpoint from the web form,
 * and so a token call refused by core's throttle (which never reaches authenticate) is seen.
 */
class RequestContext
{
    public const CHANNEL_WEB = 'web';
    public const CHANNEL_REST = 'rest';
    public const CHANNEL_SOAP = 'soap';
    public const CHANNEL_GRAPHQL = 'graphql';
    public const CHANNEL_TOKEN_ADMIN = 'token_admin';
    public const CHANNEL_TOKEN_CUSTOMER = 'token_customer';

    private const STOREFRONT_AREAS = [
        Area::AREA_FRONTEND,
        Area::AREA_WEBAPI_REST,
        Area::AREA_WEBAPI_SOAP,
        Area::AREA_GRAPHQL,
    ];

    private int $tokenDepth = 0;
    private bool $authenticateReached = false;

    public function __construct(
        private readonly ClientIp $clientIp,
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
     * (the forwarded header was missing). Per-IP counting and blocking skip those.
     */
    public function isAttributable(string $ip): bool
    {
        return $ip !== ClientIp::UNKNOWN && !$this->clientIp->isTrustedProxy($ip);
    }

    public function userAgent(): ?string
    {
        $userAgent = (string) $this->httpHeader->getHttpUserAgent();
        return $userAgent === '' ? null : $userAgent;
    }

    public function area(): string
    {
        try {
            return (string) $this->appState->getAreaCode();
        } catch (\Throwable) {
            return '';
        }
    }

    public function isStorefrontOrApi(): bool
    {
        return in_array($this->area(), self::STOREFRONT_AREAS, true);
    }

    public function customerChannel(): string
    {
        return match ($this->area()) {
            Area::AREA_GRAPHQL => self::CHANNEL_GRAPHQL,
            Area::AREA_WEBAPI_REST => $this->tokenDepth > 0 ? self::CHANNEL_TOKEN_CUSTOMER : self::CHANNEL_REST,
            Area::AREA_WEBAPI_SOAP => self::CHANNEL_SOAP,
            default => self::CHANNEL_WEB,
        };
    }

    public function enterCustomerToken(): void
    {
        $this->tokenDepth++;
        $this->authenticateReached = false;
    }

    public function leaveCustomerToken(): void
    {
        $this->tokenDepth = max(0, $this->tokenDepth - 1);
    }

    public function markAuthenticateReached(): void
    {
        $this->authenticateReached = true;
    }

    public function wasAuthenticateReached(): bool
    {
        return $this->authenticateReached;
    }
}
