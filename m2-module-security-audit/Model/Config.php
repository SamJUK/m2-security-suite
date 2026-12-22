<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;
use SamJUK\SecurityBase\Model\Severity;

class Config
{
    public const XML_PATH_AUTO_ACCEPT = 'samjuk_security_audit/drift/auto_accept_via_magento';
    public const XML_PATH_DEFAULT_SEVERITY = 'samjuk_security_audit/drift/default_severity';
    public const XML_PATH_EXTRA_CONFIG_PATHS = 'samjuk_security_audit/drift/extra_config_paths';
    public const XML_PATH_TRUSTED_HOSTS = 'samjuk_security_audit/content/trusted_hosts';

    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig
    ) {
    }

    public function isAutoAcceptViaMagento(): bool
    {
        return $this->scopeConfig->isSetFlag(self::XML_PATH_AUTO_ACCEPT);
    }

    public function getDefaultSeverity(): string
    {
        $severity = strtoupper((string) $this->scopeConfig->getValue(self::XML_PATH_DEFAULT_SEVERITY));
        return Severity::isValid($severity) ? $severity : Severity::HIGH;
    }

    /**
     * @return string[] SQL LIKE patterns, one per line, # comments ignored
     */
    public function getExtraConfigPatterns(): array
    {
        return $this->lines(self::XML_PATH_EXTRA_CONFIG_PATHS);
    }

    /**
     * @return string[] hosts scripts and iframes in stored content may load from, besides the
     *                  store's own base URLs; a URL on a line counts as its host
     */
    public function getTrustedHosts(): array
    {
        return array_values(array_filter(array_map(
            fn (string $line) => strtolower((string) (str_contains($line, '://') ? parse_url($line, PHP_URL_HOST) : strtok($line, '/'))),
            $this->lines(self::XML_PATH_TRUSTED_HOSTS)
        )));
    }

    private function lines(string $path): array
    {
        $lines = preg_split('/\R/', (string) $this->scopeConfig->getValue($path)) ?: [];
        return array_values(array_filter(
            array_map('trim', $lines),
            fn (string $line) => $line !== '' && !str_starts_with($line, '#')
        ));
    }
}
