<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service;

use Magento\Framework\Exception\NoSuchEntityException;
use Magento\Framework\HTTP\Header as HttpHeader;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Api\BlocklistRepositoryInterface;
use SamJUK\SecurityBase\Api\Data\BlocklistEntryInterface;
use SamJUK\SecurityBase\Model\BlocklistEntryFactory;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\IpAddress;
use SamJUK\SecurityBase\Model\ResourceModel\BlocklistEntry as BlocklistEntryResource;
use SamJUK\SecurityBase\Model\Text;

/**
 * IP entries are canonical addresses or CIDRs. Lookups are cached per IP (plus one cached list
 * of CIDR entries) under the shared list generation, so any write invalidates them all.
 * Allowlisted addresses are never listed and never reported as blocked.
 */
class BlocklistService
{
    public const EVENT_REFUSED = 'blocklist.refused.allowlisted';

    private const IP_CACHE_PREFIX = 'samjuk_blk_';
    private const CIDR_CACHE_KEY = 'samjuk_blk_cidr';
    private const TYPE_CACHE_PREFIX = 'samjuk_blk_type_';
    private const CACHE_LIFETIME = 300;
    private const MAX_VALUE_LENGTH = 255;

    public function __construct(
        private readonly BlocklistRepositoryInterface $blocklistRepository,
        private readonly BlocklistEntryFactory $entryFactory,
        private readonly BlocklistEntryResource $resource,
        private readonly ListCache $listCache,
        private readonly Allowlist $allowlist,
        private readonly Config $config,
        private readonly ClientIp $clientIp,
        private readonly HttpHeader $httpHeader,
        private readonly SecurityEventService $eventService,
        private readonly LoggerInterface $logger
    ) {
    }

    public function isBlocked(string $type, string $value): bool
    {
        $type = strtoupper($type);
        if ($type === BlocklistEntryInterface::TYPE_IP) {
            return $this->isIpBlocked($value);
        }
        if ($type === BlocklistEntryInterface::TYPE_EMAIL_DOMAIN) {
            $value = strtolower($value);
        }

        return in_array($value, $this->activeValues($type), true);
    }

    /**
     * Allowlist first, then the exact-IP lookup, then CIDR entries. A claimed crawler is only
     * resolved (reverse + forward DNS, cached) once the address is known to be listed.
     */
    public function isIpBlocked(string $ipAddress, ?string $userAgent = null): bool
    {
        $ip = IpAddress::canonicalise($ipAddress);
        if ($ip === null || $this->allowlist->staticMatch($ip) !== null || !$this->isIpListed($ip)) {
            return false;
        }

        return !$this->allowlist->isVerifiedSearchEngine($ip, $userAgent ?? $this->userAgentFor($ip));
    }

    public function isIpListed(string $ip): bool
    {
        $key = self::IP_CACHE_PREFIX . sha1($ip);
        $cached = $this->listCache->load($key);
        if ($cached === false) {
            $cached = $this->resource->isActiveValue(BlocklistEntryInterface::TYPE_IP, $ip) ? '1' : '0';
            $this->listCache->save($key, $cached, self::CACHE_LIFETIME);
        }

        return $cached === '1' || IpAddress::inAnyCidr($ip, $this->activeCidrs());
    }

    /**
     * Refuses (returns false and logs blocklist.refused.allowlisted) for allowlisted or reserved
     * addresses. By default, blocking an IPv6 address also lists its configured prefix.
     */
    public function blockIp(
        string $ipAddress,
        string $reason,
        string $sourceModule,
        ?string $expiresAt = null,
        bool $includeIpv6Prefix = true
    ): BlocklistEntryInterface|false {
        $value = IpAddress::canonicaliseCidr($ipAddress);
        if ($value === null) {
            $this->logger->warning(sprintf('[SecurityBase] Refused to blocklist invalid IP "%s"', $ipAddress));
            return false;
        }

        $address = explode('/', $value)[0];
        $allowReason = $this->allowlist->match($address, str_contains($value, '/') ? null : $this->userAgentFor($address));
        if ($allowReason !== null) {
            $this->recordRefusal($value, $allowReason, $reason, $sourceModule);
            return false;
        }

        $entry = $this->upsert(BlocklistEntryInterface::TYPE_IP, $value, $reason, $sourceModule, $expiresAt);

        $prefix = $includeIpv6Prefix ? $this->config->getIpv6BlockPrefix() : 0;
        if (!str_contains($value, '/') && IpAddress::isIpv6($value) && $prefix > 0 && $prefix < 128) {
            $network = IpAddress::network($value, $prefix);
            if ($network !== null) {
                $this->upsert(
                    BlocklistEntryInterface::TYPE_IP,
                    $network,
                    sprintf('%s (/%d of %s)', $reason, $prefix, $value),
                    $sourceModule,
                    $expiresAt
                );
            }
        }

        return $entry;
    }

    public function addToBlocklist(
        string $type,
        string $value,
        string $reason,
        string $sourceModule,
        ?string $expiresAt = null
    ): BlocklistEntryInterface|false {
        $type = strtoupper($type);
        if ($type === BlocklistEntryInterface::TYPE_IP) {
            return $this->blockIp($value, $reason, $sourceModule, $expiresAt);
        }
        if ($type === BlocklistEntryInterface::TYPE_EMAIL_DOMAIN) {
            $value = strtolower($value);
        }

        return $this->upsert($type, $value, $reason, $sourceModule, $expiresAt);
    }

    public function removeFromBlocklist(string $type, string $value): bool
    {
        try {
            $entry = $this->blocklistRepository->getByTypeAndValue(...$this->normalise($type, $value));
        } catch (NoSuchEntityException) {
            return false;
        }

        $this->blocklistRepository->delete($entry);
        $this->logger->info(sprintf('[SecurityBase] Removed from blocklist: %s = %s', $type, $value));
        return true;
    }

    public function deactivate(string $type, string $value): bool
    {
        try {
            $entry = $this->blocklistRepository->getByTypeAndValue(...$this->normalise($type, $value));
        } catch (NoSuchEntityException) {
            return false;
        }

        $entry->setIsActive(false);
        $this->blocklistRepository->save($entry);
        return true;
    }

    public function isUserAgentBlocked(string $userAgent): bool
    {
        return $this->isBlocked(BlocklistEntryInterface::TYPE_USER_AGENT, $userAgent);
    }

    public function isEmailDomainBlocked(string $email): bool
    {
        $parts = explode('@', $email);
        return count($parts) === 2 && $this->isBlocked(BlocklistEntryInterface::TYPE_EMAIL_DOMAIN, $parts[1]);
    }

    public function isAddressBlocked(string $addressHash): bool
    {
        return $this->isBlocked(BlocklistEntryInterface::TYPE_ADDRESS_HASH, $addressHash);
    }

    public function blockUserAgent(
        string $userAgent,
        string $reason,
        string $sourceModule,
        ?string $expiresAt = null
    ): BlocklistEntryInterface {
        return $this->upsert(BlocklistEntryInterface::TYPE_USER_AGENT, $userAgent, $reason, $sourceModule, $expiresAt);
    }

    public function blockEmailDomain(
        string $domain,
        string $reason,
        string $sourceModule,
        ?string $expiresAt = null
    ): BlocklistEntryInterface {
        return $this->upsert(
            BlocklistEntryInterface::TYPE_EMAIL_DOMAIN,
            strtolower($domain),
            $reason,
            $sourceModule,
            $expiresAt
        );
    }

    public function generateAddressHash(array $addressData): string
    {
        $normalized = [
            'street' => strtolower(trim($addressData['street'] ?? '')),
            'city' => strtolower(trim($addressData['city'] ?? '')),
            'postcode' => strtolower(trim($addressData['postcode'] ?? '')),
            'country_id' => strtoupper(trim($addressData['country_id'] ?? '')),
        ];

        return hash('sha256', json_encode($normalized));
    }

    public function getActiveEntriesByType(string $type): array
    {
        return $this->blocklistRepository->getActiveByType($type);
    }

    public function export(?string $type = null): array
    {
        return $this->blocklistRepository->exportToArray($type);
    }

    public function import(array $data, bool $merge = true): int
    {
        $count = $this->blocklistRepository->importFromArray($data, $merge);
        $this->listCache->bump();
        return $count;
    }

    private function upsert(
        string $type,
        string $value,
        string $reason,
        string $sourceModule,
        ?string $expiresAt
    ): BlocklistEntryInterface {
        if (mb_strlen($value) > self::MAX_VALUE_LENGTH) {
            throw new \InvalidArgumentException(sprintf(
                'Blocklist value is %d characters, the limit is %d',
                mb_strlen($value),
                self::MAX_VALUE_LENGTH
            ));
        }
        $reason = Text::fit($reason, 500);
        $sourceModule = Text::fit($sourceModule, 100);
        try {
            $entry = $this->blocklistRepository->getByTypeAndValue($type, $value);
        } catch (NoSuchEntityException) {
            $entry = $this->entryFactory->create();
            $entry->setType($type);
            $entry->setValue($value);
            $entry->setSourceModule($sourceModule);
        }

        $entry->setReason($reason);
        $entry->setIsActive(true);
        $entry->setExpiresAt($expiresAt);
        $this->blocklistRepository->save($entry);

        $this->logger->info(sprintf('[SecurityBase] Added to blocklist: %s = %s (Reason: %s)', $type, $value, $reason));
        return $entry;
    }

    /**
     * @return array{0: string, 1: string}
     */
    private function normalise(string $type, string $value): array
    {
        $type = strtoupper($type);
        return match ($type) {
            BlocklistEntryInterface::TYPE_IP => [$type, IpAddress::canonicaliseCidr($value) ?? $value],
            BlocklistEntryInterface::TYPE_EMAIL_DOMAIN => [$type, strtolower($value)],
            default => [$type, $value],
        };
    }

    private function recordRefusal(string $value, string $allowReason, string $blockReason, string $sourceModule): void
    {
        try {
            $this->eventService->info(
                self::EVENT_REFUSED,
                'base',
                sprintf('Refused to blocklist %s: %s', $value, $allowReason),
                'ip',
                $value,
                ['allowlist_reason' => $allowReason, 'block_reason' => $blockReason, 'source_module' => $sourceModule]
            );
        } catch (\Throwable $e) {
            $this->logger->error('[SecurityBase] Could not record blocklist refusal: ' . $e->getMessage());
        }
    }

    private function userAgentFor(string $ip): ?string
    {
        if ($this->clientIp->get() !== $ip) {
            return null;
        }
        $userAgent = $this->httpHeader->getHttpUserAgent();
        return $userAgent !== '' ? $userAgent : null;
    }

    /**
     * @return string[]
     */
    private function activeCidrs(): array
    {
        $cached = $this->listCache->load(self::CIDR_CACHE_KEY);
        if ($cached !== false) {
            return json_decode($cached, true) ?: [];
        }

        $cidrs = $this->resource->getActiveCidrs();
        $this->listCache->save(self::CIDR_CACHE_KEY, (string) json_encode($cidrs), self::CACHE_LIFETIME);
        return $cidrs;
    }

    /**
     * @return string[]
     */
    private function activeValues(string $type): array
    {
        $key = self::TYPE_CACHE_PREFIX . strtolower($type);
        $cached = $this->listCache->load($key);
        if ($cached !== false) {
            return json_decode($cached, true) ?: [];
        }

        $values = $this->resource->getActiveValues($type);
        $this->listCache->save($key, (string) json_encode($values), self::CACHE_LIFETIME);
        return $values;
    }
}
