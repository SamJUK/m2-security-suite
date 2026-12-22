<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Api;

use Magento\Framework\Api\SearchCriteriaInterface;
use Magento\Framework\Exception\CouldNotDeleteException;
use Magento\Framework\Exception\CouldNotSaveException;
use Magento\Framework\Exception\NoSuchEntityException;
use SamJUK\SecurityBase\Api\Data\BlocklistEntryInterface;

/**
 * Blocklist Repository Interface
 */
interface BlocklistRepositoryInterface
{
    /**
     * Save blocklist entry
     *
     * @param BlocklistEntryInterface $entry
     * @return BlocklistEntryInterface
     * @throws CouldNotSaveException
     */
    public function save(BlocklistEntryInterface $entry): BlocklistEntryInterface;

    /**
     * Get entry by ID
     *
     * @param int $entryId
     * @return BlocklistEntryInterface
     * @throws NoSuchEntityException
     */
    public function getById(int $entryId): BlocklistEntryInterface;

    /**
     * Get entry by type and value
     *
     * @param string $type
     * @param string $value
     * @return BlocklistEntryInterface
     * @throws NoSuchEntityException
     */
    public function getByTypeAndValue(string $type, string $value): BlocklistEntryInterface;

    /**
     * Delete entry
     *
     * @param BlocklistEntryInterface $entry
     * @return bool
     * @throws CouldNotDeleteException
     */
    public function delete(BlocklistEntryInterface $entry): bool;

    /**
     * Delete entry by ID
     *
     * @param int $entryId
     * @return bool
     * @throws CouldNotDeleteException
     * @throws NoSuchEntityException
     */
    public function deleteById(int $entryId): bool;

    /**
     * Get entries by criteria
     *
     * @param SearchCriteriaInterface $searchCriteria
     * @return \Magento\Framework\Api\SearchResultsInterface
     */
    public function getList(SearchCriteriaInterface $searchCriteria);

    /**
     * Get all active entries by type
     *
     * @param string $type
     * @return BlocklistEntryInterface[]
     */
    public function getActiveByType(string $type): array;

    /**
     * Delete expired entries
     *
     * @return int Number of deleted entries
     */
    public function deleteExpiredEntries(): int;

    /**
     * Export blocklist to array format
     *
     * @param string|null $type Filter by type
     * @return array
     */
    public function exportToArray(?string $type = null): array;

    /**
     * Import blocklist from array
     *
     * @param array $data
     * @param bool $merge If true, merge with existing entries; if false, replace
     * @return int Number of imported entries
     */
    public function importFromArray(array $data, bool $merge = true): int;
}
