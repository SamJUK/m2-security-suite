<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Api;

use Magento\Framework\Api\SearchCriteriaInterface;
use Magento\Framework\Exception\CouldNotDeleteException;
use Magento\Framework\Exception\CouldNotSaveException;
use Magento\Framework\Exception\NoSuchEntityException;
use SamJUK\SecurityBase\Api\Data\SecurityEventInterface;

/**
 * Security Event Repository Interface
 */
interface SecurityEventRepositoryInterface
{
    /**
     * Save security event
     *
     * @param SecurityEventInterface $event
     * @return SecurityEventInterface
     * @throws CouldNotSaveException
     */
    public function save(SecurityEventInterface $event): SecurityEventInterface;

    /**
     * Get event by ID
     *
     * @param int $eventId
     * @return SecurityEventInterface
     * @throws NoSuchEntityException
     */
    public function getById(int $eventId): SecurityEventInterface;

    /**
     * Delete event
     *
     * @param SecurityEventInterface $event
     * @return bool
     * @throws CouldNotDeleteException
     */
    public function delete(SecurityEventInterface $event): bool;

    /**
     * Delete event by ID
     *
     * @param int $eventId
     * @return bool
     * @throws CouldNotDeleteException
     * @throws NoSuchEntityException
     */
    public function deleteById(int $eventId): bool;

    /**
     * Get events by criteria
     *
     * @param SearchCriteriaInterface $searchCriteria
     * @return \Magento\Framework\Api\SearchResultsInterface
     */
    public function getList(SearchCriteriaInterface $searchCriteria);
}
