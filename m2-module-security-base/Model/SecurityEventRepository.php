<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model;

use Magento\Framework\Api\SearchCriteria\CollectionProcessorInterface;
use Magento\Framework\Api\SearchCriteriaInterface;
use Magento\Framework\Api\SearchResultsInterface;
use Magento\Framework\Api\SearchResultsInterfaceFactory;
use Magento\Framework\Exception\CouldNotDeleteException;
use Magento\Framework\Exception\CouldNotSaveException;
use Magento\Framework\Exception\NoSuchEntityException;
use SamJUK\SecurityBase\Api\Data\SecurityEventInterface;
use SamJUK\SecurityBase\Api\SecurityEventRepositoryInterface;
use SamJUK\SecurityBase\Model\ResourceModel\SecurityEvent as SecurityEventResource;
use SamJUK\SecurityBase\Model\ResourceModel\SecurityEvent\CollectionFactory;

/**
 * Security Event Repository
 */
class SecurityEventRepository implements SecurityEventRepositoryInterface
{
    public function __construct(
        private readonly SecurityEventResource $resource,
        private readonly SecurityEventFactory $eventFactory,
        private readonly CollectionFactory $collectionFactory,
        private readonly CollectionProcessorInterface $collectionProcessor,
        private readonly SearchResultsInterfaceFactory $searchResultsFactory
    ) {
    }

    /**
     * @inheritdoc
     */
    public function save(SecurityEventInterface $event): SecurityEventInterface
    {
        try {
            $this->resource->save($event);
        } catch (\Exception $e) {
            throw new CouldNotSaveException(
                __('Could not save security event: %1', $e->getMessage()),
                $e
            );
        }
        return $event;
    }

    /**
     * @inheritdoc
     */
    public function getById(int $eventId): SecurityEventInterface
    {
        $event = $this->eventFactory->create();
        $this->resource->load($event, $eventId);
        if (!$event->getEventId()) {
            throw new NoSuchEntityException(
                __('Security event with id "%1" does not exist.', $eventId)
            );
        }
        return $event;
    }

    /**
     * @inheritdoc
     */
    public function delete(SecurityEventInterface $event): bool
    {
        try {
            $this->resource->delete($event);
        } catch (\Exception $e) {
            throw new CouldNotDeleteException(
                __('Could not delete security event: %1', $e->getMessage()),
                $e
            );
        }
        return true;
    }

    /**
     * @inheritdoc
     */
    public function deleteById(int $eventId): bool
    {
        return $this->delete($this->getById($eventId));
    }

    /**
     * @inheritdoc
     */
    public function getList(SearchCriteriaInterface $searchCriteria): SearchResultsInterface
    {
        $collection = $this->collectionFactory->create();
        $this->collectionProcessor->process($searchCriteria, $collection);

        $searchResults = $this->searchResultsFactory->create();
        $searchResults->setSearchCriteria($searchCriteria);
        $searchResults->setItems($collection->getItems());
        $searchResults->setTotalCount($collection->getSize());

        return $searchResults;
    }
}
