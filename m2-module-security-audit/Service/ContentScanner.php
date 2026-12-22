<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Service;

use Magento\Framework\UrlInterface;
use Magento\Store\Model\StoreManagerInterface;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityAudit\Api\ContentProviderInterface;
use SamJUK\SecurityAudit\Api\SnapshotProviderInterface;
use SamJUK\SecurityAudit\Model\Config;
use SamJUK\SecurityBase\Service\ContentSignatures;

/**
 * Runs ContentSignatures over an entity's raw markup. Scripts and iframes may load from the
 * store's own base URLs and the configured trusted hosts. Never throws: a failed lookup must not
 * stop the scan it is part of.
 */
class ContentScanner
{
    private const URL_TYPES = [UrlInterface::URL_TYPE_WEB, UrlInterface::URL_TYPE_LINK, UrlInterface::URL_TYPE_STATIC, UrlInterface::URL_TYPE_MEDIA];

    /** @var string[]|null */
    private ?array $trustedHosts = null;

    public function __construct(
        private readonly ContentSignatures $signatures,
        private readonly StoreManagerInterface $storeManager,
        private readonly Config $config,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * @return array<string, string> signature id => "field: match"
     */
    public function scan(SnapshotProviderInterface $provider, string $entityId): array
    {
        if (!$provider instanceof ContentProviderInterface) {
            return [];
        }
        try {
            $hits = [];
            foreach ($provider->content([$entityId])[$entityId] ?? [] as $field => $text) {
                foreach ($this->signatures->scan((string) $text, $this->trustedHosts(), $provider->getContentContext()) as $id => $match) {
                    $hits[$id] ??= $field . ': ' . $match;
                }
            }
            ksort($hits);
            return $hits;
        } catch (\Throwable $e) {
            $this->logger->error('[SecurityAudit] Content signature scan failed: ' . $e->getMessage(), ['exception' => $e]);
            return [];
        }
    }

    /**
     * @return string[]
     */
    public function trustedHosts(): array
    {
        if ($this->trustedHosts !== null) {
            return $this->trustedHosts;
        }
        $hosts = $this->config->getTrustedHosts();
        foreach ($this->storeManager->getStores(true) as $store) {
            foreach (self::URL_TYPES as $type) {
                foreach ([false, true] as $secure) {
                    $hosts[] = (string) parse_url((string) $store->getBaseUrl($type, $secure), PHP_URL_HOST);
                }
            }
        }
        return $this->trustedHosts = array_values(array_unique(array_filter(array_map('strtolower', $hosts))));
    }
}
