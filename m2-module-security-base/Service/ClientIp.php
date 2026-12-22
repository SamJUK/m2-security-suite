<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service;

use Magento\Framework\App\RequestInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\IpAddress;

/**
 * Resolves the client IP without trusting anything the client can forge.
 *
 * The forwarded header is only read when REMOTE_ADDR is a configured trusted proxy.
 * X-Forwarded-For is walked right to left past trusted proxies; the first untrusted
 * hop is the client. Core RemoteAddress takes the leftmost (client-controlled) entry.
 */
class ClientIp
{
    public const UNKNOWN = '0.0.0.0';
    public const HEADER_NONE = 'none';
    public const HEADER_XFF = 'X-Forwarded-For';

    public const HEADERS = [
        self::HEADER_XFF => 'HTTP_X_FORWARDED_FOR',
        'CF-Connecting-IP' => 'HTTP_CF_CONNECTING_IP',
        'True-Client-IP' => 'HTTP_TRUE_CLIENT_IP',
        'X-Real-IP' => 'HTTP_X_REAL_IP',
    ];

    public function __construct(
        private readonly RequestInterface $request,
        private readonly Config $config
    ) {
    }

    public function get(): string
    {
        $header = $this->config->getForwardedHeader();
        $serverKey = self::HEADERS[$header] ?? null;

        return $this->resolve(
            $this->server('REMOTE_ADDR'),
            $header,
            $serverKey ? $this->server($serverKey) : null,
            $this->config->getTrustedProxies()
        );
    }

    /**
     * @param string[] $trustedProxies canonical IPs or CIDRs
     */
    public function resolve(?string $remoteAddr, string $header, ?string $headerValue, array $trustedProxies): string
    {
        $remote = IpAddress::canonicalise($remoteAddr);
        if ($remote === null) {
            return self::UNKNOWN;
        }

        if (!isset(self::HEADERS[$header])
            || $headerValue === null
            || trim($headerValue) === ''
            || !IpAddress::inAnyCidr($remote, $trustedProxies)
        ) {
            return $remote;
        }

        if ($header !== self::HEADER_XFF) {
            return IpAddress::canonicalise($headerValue) ?? $remote;
        }

        $nearestTrusted = $remote;
        foreach (array_reverse(explode(',', $headerValue)) as $hop) {
            $hop = IpAddress::canonicalise($hop);
            if ($hop === null) {
                return $nearestTrusted;
            }
            if (!IpAddress::inAnyCidr($hop, $trustedProxies)) {
                return $hop;
            }
            $nearestTrusted = $hop;
        }

        return $nearestTrusted;
    }

    public function isTrustedProxy(string $ip): bool
    {
        return IpAddress::inAnyCidr($ip, $this->config->getTrustedProxies());
    }

    private function server(string $key): ?string
    {
        $value = method_exists($this->request, 'getServer')
            ? $this->request->getServer($key)
            : ($_SERVER[$key] ?? null);

        return is_string($value) ? $value : null;
    }
}
