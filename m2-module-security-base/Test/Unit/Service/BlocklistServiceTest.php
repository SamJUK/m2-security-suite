<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service;

use Magento\Framework\Exception\NoSuchEntityException;
use Magento\Framework\HTTP\Header as HttpHeader;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Api\BlocklistRepositoryInterface;
use SamJUK\SecurityBase\Api\Data\BlocklistEntryInterface;
use SamJUK\SecurityBase\Model\BlocklistEntryFactory;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\ResourceModel\BlocklistEntry as BlocklistEntryResource;
use SamJUK\SecurityBase\Service\Allowlist;
use SamJUK\SecurityBase\Service\BlocklistService;
use SamJUK\SecurityBase\Service\ClientIp;
use SamJUK\SecurityBase\Service\ListCache;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityBase\Test\Unit\Fake\ArrayCache;

class BlocklistServiceTest extends TestCase
{
    private BlocklistRepositoryInterface&MockObject $repository;
    private BlocklistEntryFactory&MockObject $entryFactory;
    private BlocklistEntryResource&MockObject $resource;
    private ListCache $listCache;
    private Allowlist&MockObject $allowlist;
    private Config&MockObject $config;
    private SecurityEventService&MockObject $eventService;
    private BlocklistService $service;
    /** @var string[] */
    private array $saved = [];

    protected function setUp(): void
    {
        $this->repository = $this->createMock(BlocklistRepositoryInterface::class);
        $this->entryFactory = $this->createMock(BlocklistEntryFactory::class);
        $this->resource = $this->createMock(BlocklistEntryResource::class);
        $this->listCache = new ListCache(new ArrayCache());
        $this->allowlist = $this->createMock(Allowlist::class);
        $this->config = $this->createMock(Config::class);
        $this->eventService = $this->createMock(SecurityEventService::class);

        $clientIp = $this->createMock(ClientIp::class);
        $clientIp->method('get')->willReturn('198.51.100.200');

        $this->service = new BlocklistService(
            $this->repository,
            $this->entryFactory,
            $this->resource,
            $this->listCache,
            $this->allowlist,
            $this->config,
            $clientIp,
            $this->createMock(HttpHeader::class),
            $this->eventService,
            $this->createMock(LoggerInterface::class)
        );

        $this->repository->method('getByTypeAndValue')->willThrowException(new NoSuchEntityException());
        $this->entryFactory->method('create')->willReturnCallback(fn () => $this->newEntry());
    }

    public function testAllowlistIsCheckedBeforeTheBlocklist(): void
    {
        $this->allowlist->method('staticMatch')->willReturn(Allowlist::REASON_ADMIN_IP);
        $this->resource->expects($this->never())->method('isActiveValue');

        $this->assertFalse($this->service->isIpBlocked('203.0.113.5'));
    }

    public function testExactLookupIsCachedPerIpUntilAnyWriteBumpsTheGeneration(): void
    {
        $this->resource->expects($this->exactly(2))->method('isActiveValue')
            ->with('IP', '203.0.113.5')->willReturn(true);

        $this->assertTrue($this->service->isIpBlocked('203.0.113.5'));
        $this->assertTrue($this->service->isIpBlocked('203.0.113.5'));

        $this->listCache->bump();
        $this->assertTrue($this->service->isIpBlocked('203.0.113.5'));
    }

    public function testCidrEntriesMatch(): void
    {
        $this->resource->method('isActiveValue')->willReturn(false);
        $this->resource->expects($this->once())->method('getActiveCidrs')->willReturn(['203.0.113.0/24', '2001:db8::/64']);

        $this->assertTrue($this->service->isIpBlocked('203.0.113.99'));
        $this->assertTrue($this->service->isIpBlocked('2001:db8::abcd'));
        $this->assertFalse($this->service->isIpBlocked('198.51.100.1'));
    }

    public function testLookupUsesCanonicalIp(): void
    {
        $this->resource->expects($this->once())->method('isActiveValue')->with('IP', '2001:db8::1')->willReturn(true);
        $this->assertTrue($this->service->isIpBlocked('2001:DB8:0:0::1'));
    }

    public function testGenericIsBlockedRoutesIpThroughTheIpPath(): void
    {
        $this->resource->expects($this->once())->method('isActiveValue')->with('IP', '203.0.113.5')->willReturn(true);
        $this->assertTrue($this->service->isBlocked('ip', '203.0.113.5'));
    }

    public function testVerifiedCrawlerIsNeverReportedBlocked(): void
    {
        $this->resource->method('isActiveValue')->willReturn(true);
        $this->allowlist->method('isVerifiedSearchEngine')->willReturn(true);

        $this->assertFalse($this->service->isIpBlocked('66.249.66.1', 'Googlebot/2.1'));
    }

    public function testBlockIpRefusesAllowlistedAddressAndLogsInfoEvent(): void
    {
        $this->allowlist->method('match')->willReturn(Allowlist::REASON_RESERVED);
        $this->repository->expects($this->never())->method('save');
        $this->eventService->expects($this->once())->method('info')
            ->with(BlocklistService::EVENT_REFUSED, $this->anything(), $this->stringContains('10.0.0.1'));

        $this->assertFalse($this->service->blockIp('10.0.0.1', 'brute force', 'login'));
    }

    public function testAddToBlocklistIpTypeGoesThroughTheSameGuard(): void
    {
        $this->allowlist->method('match')->willReturn(Allowlist::REASON_RESERVED);
        $this->repository->expects($this->never())->method('save');

        $this->assertFalse($this->service->addToBlocklist('ip', '127.0.0.1', 'x', 'login'));
    }

    public function testBlockIpRejectsInvalidAddress(): void
    {
        $this->repository->expects($this->never())->method('save');
        $this->assertFalse($this->service->blockIp('not-an-ip', 'x', 'login'));
    }

    public function testBlockIpv6AlsoBlocksConfiguredPrefix(): void
    {
        $this->config->method('getIpv6BlockPrefix')->willReturn(64);
        $this->repository->expects($this->exactly(2))->method('save');

        $entry = $this->service->blockIp('2001:DB8:1:2:0:0:0:5', 'scanner', 'webapi');

        $this->assertNotFalse($entry);
        $this->assertSame(['2001:db8:1:2::5', '2001:db8:1:2::/64'], $this->saved);
    }

    public function testBlockIpv4StoresSingleCanonicalEntry(): void
    {
        $this->config->method('getIpv6BlockPrefix')->willReturn(64);
        $this->service->blockIp('::ffff:203.0.113.9', 'scanner', 'webapi');

        $this->assertSame(['203.0.113.9'], $this->saved);
    }

    public function testExactBlockLeavesOtherAddressesInThePrefixAlone(): void
    {
        $this->config->method('getIpv6BlockPrefix')->willReturn(64);
        $this->service->blockIp('2001:db8:1:2::5', 'honeypot', 'ratelimit', null, false);

        $this->assertSame(['2001:db8:1:2::5'], $this->saved);
        $this->resource->method('isActiveValue')->willReturnCallback(
            fn (string $type, string $ip): bool => in_array($ip, $this->saved, true)
        );
        $this->resource->method('getActiveCidrs')->willReturn(array_filter($this->saved, fn ($ip) => str_contains($ip, '/')));
        $this->assertTrue($this->service->isIpBlocked('2001:db8:1:2::5'));
        $this->assertFalse($this->service->isIpBlocked('2001:db8:1:2::6'));
    }

    public function testNonIpTypesAreUpserted(): void
    {
        $this->repository->expects($this->once())->method('save');
        $this->service->addToBlocklist('email_domain', 'Evil.Example', 'x', 'fraud');

        $this->assertSame(['evil.example'], $this->saved);
    }

    public function testImportBumpsTheGeneration(): void
    {
        $listed = false;
        $this->resource->method('isActiveValue')->willReturnCallback(function () use (&$listed) {
            return $listed;
        });
        $this->resource->method('getActiveCidrs')->willReturn([]);
        $this->assertFalse($this->service->isIpBlocked('203.0.113.5'));

        $listed = true;
        $this->assertFalse($this->service->isIpBlocked('203.0.113.5'), 'cached until a write');

        $this->repository->method('importFromArray')->willReturn(1);
        $this->service->import(['entries' => []]);
        $this->assertTrue($this->service->isIpBlocked('203.0.113.5'));
    }

    /**
     * @dataProvider addressHashProvider
     */
    public function testGenerateAddressHashNormalizesData(array $first, array $second, bool $same): void
    {
        $this->assertSame(
            $same,
            $this->service->generateAddressHash($first) === $this->service->generateAddressHash($second)
        );
    }

    public static function addressHashProvider(): array
    {
        $base = ['street' => '1 Main St', 'city' => 'Leeds', 'postcode' => 'LS1 1AA', 'country_id' => 'GB'];
        return [
            'case and whitespace' => [$base, ['street' => ' 1 MAIN ST ', 'city' => 'leeds', 'postcode' => 'ls1 1aa', 'country_id' => 'gb'], true],
            'different street' => [$base, ['street' => '2 Main St'] + $base, false],
        ];
    }

    private function newEntry(): BlocklistEntryInterface
    {
        $entry = $this->createMock(BlocklistEntryInterface::class);
        $entry->method('setValue')->willReturnCallback(function (string $value) use ($entry) {
            $this->saved[] = $value;
            return $entry;
        });
        $entry->method('getValue')->willReturnCallback(fn () => end($this->saved));
        foreach (['setType', 'setReason', 'setSourceModule', 'setIsActive', 'setExpiresAt'] as $method) {
            $entry->method($method)->willReturnSelf();
        }
        return $entry;
    }
}
