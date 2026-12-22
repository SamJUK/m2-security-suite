<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;
use SamJUK\SecurityBase\Api\JitteredConfigInterface;
use SamJUK\SecurityBase\Service\InstallJitter;

class Config implements JitteredConfigInterface
{
    public const MODE_OFF = 'off';
    public const MODE_LOG = 'log';
    public const MODE_BLOCK = 'block';

    private const INSPECTOR = 'samjuk_security_webapi/inspector/';
    private const GUEST_CART_ORDER_MODE = 'samjuk_security_webapi/guest_cart_order/mode';
    private const INTEGRATION_ALLOWLIST_MODE = 'samjuk_security_webapi/integration_allowlist/mode';
    private const INTEGRATION_NEW_IP_MODE = 'samjuk_security_webapi/integration_allowlist/new_ip_mode';
    private const GRAPHQL_LIMITS_WITH_DETAIL = 'samjuk_security_webapi/graphql_guards/enforce_with_detail';
    private const CART_VELOCITY = 'samjuk_security_webapi/cart_velocity/';

    private const JITTERED = [
        self::INSPECTOR . 'max_depth' => 10,
        self::INSPECTOR . 'max_anonymous_body_kb' => 256,
        self::CART_VELOCITY . 'threshold' => 30,
        self::CART_VELOCITY . 'window' => 600,
    ];

    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly InstallJitter $jitter
    ) {
    }

    public function getJitteredDefaults(): array
    {
        return self::JITTERED;
    }

    public function getRuleMode(string $rule): string
    {
        return $this->mode(self::INSPECTOR . 'rule_' . $rule, self::MODE_LOG);
    }

    public function inspectTrustedCallers(): bool
    {
        return $this->scopeConfig->isSetFlag(self::INSPECTOR . 'inspect_trusted');
    }

    /**
     * @return string[]
     */
    public function getSuspiciousKeys(): array
    {
        return $this->lines(self::INSPECTOR . 'suspicious_keys');
    }

    public function getMaxDepth(): int
    {
        return $this->jittered(self::INSPECTOR . 'max_depth', 1);
    }

    public function getMaxAnonymousBodyBytes(): int
    {
        return $this->jittered(self::INSPECTOR . 'max_anonymous_body_kb', 1) * 1024;
    }

    /**
     * @return string[]
     */
    public function getPathAllowlist(): array
    {
        return $this->lines(self::INSPECTOR . 'path_allowlist');
    }

    public function getGuestCartOrderMode(): string
    {
        return $this->mode(self::GUEST_CART_ORDER_MODE, self::MODE_OFF);
    }

    public function getIntegrationAllowlistMode(): string
    {
        return $this->mode(self::INTEGRATION_ALLOWLIST_MODE, self::MODE_LOG);
    }

    public function getIntegrationNewIpMode(): string
    {
        return $this->mode(self::INTEGRATION_NEW_IP_MODE, self::MODE_LOG) === self::MODE_OFF ? self::MODE_OFF : self::MODE_LOG;
    }

    public function enforceGraphQlLimitsWithDetail(): bool
    {
        return $this->scopeConfig->isSetFlag(self::GRAPHQL_LIMITS_WITH_DETAIL);
    }

    public function getCartVelocityMode(): string
    {
        return $this->mode(self::CART_VELOCITY . 'mode', self::MODE_LOG);
    }

    public function getCartVelocityThreshold(): int
    {
        return $this->jittered(self::CART_VELOCITY . 'threshold', 1);
    }

    public function getCartVelocityWindow(): int
    {
        return $this->jittered(self::CART_VELOCITY . 'window', 10);
    }

    private function jittered(string $path, int $min): int
    {
        $value = $this->scopeConfig->getValue($path);
        return max($min, (int) ($value !== null && (int) $value > 0 ? $value : $this->jitter->jitter($path, self::JITTERED[$path])));
    }

    private function mode(string $path, string $default): string
    {
        $value = (string) $this->scopeConfig->getValue($path);
        return in_array($value, [self::MODE_OFF, self::MODE_LOG, self::MODE_BLOCK], true) ? $value : $default;
    }

    /**
     * @return string[]
     */
    private function lines(string $path): array
    {
        $lines = preg_split('/\R/', (string) $this->scopeConfig->getValue($path)) ?: [];
        return array_values(array_filter(
            array_map('trim', $lines),
            static fn (string $line): bool => $line !== '' && $line[0] !== '#'
        ));
    }
}
