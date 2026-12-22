<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Model;

use Magento\Framework\Api\SearchCriteria\CollectionProcessorInterface;
use Magento\Framework\Api\SearchResultsInterfaceFactory;
use Magento\Framework\Exception\CouldNotSaveException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\BlocklistEntry;
use SamJUK\SecurityBase\Model\BlocklistEntryFactory;
use SamJUK\SecurityBase\Model\BlocklistRepository;
use SamJUK\SecurityBase\Model\ResourceModel\BlocklistEntry as Resource;
use SamJUK\SecurityBase\Model\ResourceModel\BlocklistEntry\Collection;
use SamJUK\SecurityBase\Model\ResourceModel\BlocklistEntry\CollectionFactory;

class BlocklistRepositoryTest extends TestCase
{
    private const VALID = ['type' => 'IP', 'value' => '203.0.113.1'];
    private Resource $resource;
    private BlocklistRepository $repository;

    protected function setUp(): void
    {
        $this->resource = $this->createMock(Resource::class);
        $factory = $this->createMock(BlocklistEntryFactory::class);
        $factory->method('create')->willReturnCallback(fn () => $this->entry());
        $collection = $this->createMock(Collection::class);
        $collection->method('getIterator')->willReturn(new \ArrayIterator([$this->entry()]));
        $collections = $this->createMock(CollectionFactory::class);
        $collections->method('create')->willReturn($collection);
        $this->repository = new BlocklistRepository(
            $this->resource,
            $factory,
            $collections,
            $this->createMock(CollectionProcessorInterface::class),
            $this->createMock(SearchResultsInterfaceFactory::class)
        );
    }

    private function entry(): BlocklistEntry
    {
        return $this->getMockBuilder(BlocklistEntry::class)->disableOriginalConstructor()->onlyMethods([])->getMock();
    }

    public static function invalidFiles(): array
    {
        return [
            'missing value' => [['entries' => [self::VALID, ['type' => 'IP']]]],
            'missing type' => [['entries' => [['value' => '203.0.113.9']]]],
            'invalid address' => [['entries' => [['type' => 'IP', 'value' => 'broken']]]],
            'null flag' => [['entries' => [self::VALID + ['is_active' => null]]]],
            'invalid flag' => [['entries' => [self::VALID + ['is_active' => 'false']]]],
            'invalid date' => [['entries' => [self::VALID + ['expires_at' => '2026-02-29 00:00:00']]]],
            'invalid date with null byte' => [['entries' => [self::VALID + ['expires_at' => "a\0b"]]]],
            'missing entries' => [[]],
            'wrong shape' => [['entries' => 'broken']],
            'count mismatch' => [['entries' => [], 'total_count' => 2]],
        ];
    }

    #[DataProvider('invalidFiles')]
    public function testInvalidReplacementNeverChangesTheList(array $file): void
    {
        $this->resource->expects(self::never())->method('delete');
        $this->resource->expects(self::never())->method('save');
        $this->expectException(\InvalidArgumentException::class);
        $this->repository->importFromArray($file, false);
    }

    public function testReplacementRollsBackOnSecondWriteFailure(): void
    {
        $this->resource->expects(self::once())->method('beginTransaction');
        $this->resource->expects(self::once())->method('delete');
        $this->resource->expects(self::exactly(2))->method('save')->willReturnCallback(static function ($entry) {
            if ($entry->getValue() === 'example.org') {
                throw new \RuntimeException('write failed');
            }
        });
        $this->resource->expects(self::once())->method('rollBack');
        $this->resource->expects(self::never())->method('commit');
        $this->expectException(CouldNotSaveException::class);
        $this->repository->importFromArray(['entries' => [
            self::VALID,
            ['type' => 'EMAIL_DOMAIN', 'value' => 'example.org'],
        ]], false);
    }

    public function testValidReplacementCommits(): void
    {
        $this->resource->expects(self::once())->method('beginTransaction');
        $this->resource->expects(self::once())->method('delete');
        $this->resource->expects(self::once())->method('save')->with(self::callback(
            static fn ($entry) => $entry->getValue() === '203.0.113.1' && !$entry->isActive()
        ));
        $this->resource->expects(self::once())->method('commit');
        $this->resource->expects(self::never())->method('rollBack');
        $file = ['entries' => [self::VALID + ['is_active' => false]]];
        self::assertSame(1, $this->repository->importFromArray($file, false));
    }

    public function testMergeUpdatesExistingEntryWithoutDeletingOthers(): void
    {
        $this->resource->method('getByTypeAndValue')->willReturn(self::VALID + ['blocklist_id' => 3]);
        $this->resource->expects(self::never())->method('delete');
        $this->resource->expects(self::once())->method('save')->with(self::callback(
            static fn ($entry) => $entry->getBlocklistId() === 3 && $entry->getReason() === 'updated'
        ));
        self::assertSame(1, $this->repository->importFromArray(['entries' => [self::VALID + ['reason' => 'updated']]]));
    }
}
