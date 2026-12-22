<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Service;

use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Store\Model\ScopeInterface;
use Magento\Store\Model\StoreManagerInterface;

class StoreHosts
{
    private const PATHS = [
        'web/unsecure/base_url',
        'web/secure/base_url',
        'web/unsecure/base_link_url',
        'web/secure/base_link_url',
        'web/unsecure/base_static_url',
        'web/secure/base_static_url',
        'web/unsecure/base_media_url',
        'web/secure/base_media_url',
    ];

    /** @var string[]|null */
    private ?array $hosts = null;

    public function __construct(
        private readonly StoreManagerInterface $storeManager,
        private readonly ScopeConfigInterface $scopeConfig
    ) {
    }

    /**
     * @return string[]
     */
    public function get(): array
    {
        if ($this->hosts !== null) {
            return $this->hosts;
        }
        $hosts = [];
        foreach ($this->storeManager->getStores() as $store) {
            foreach (self::PATHS as $path) {
                $host = parse_url((string) $this->scopeConfig->getValue($path, ScopeInterface::SCOPE_STORE, $store->getId()), PHP_URL_HOST);
                if (is_string($host) && $host !== '') {
                    $hosts[strtolower($host)] = true;
                }
            }
        }
        return $this->hosts = array_keys($hosts);
    }
}
