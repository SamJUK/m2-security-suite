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
use SamJUK\SecurityBase\Api\Data\BlocklistEntryInterface;
use SamJUK\SecurityBase\Api\BlocklistRepositoryInterface;
use SamJUK\SecurityBase\Model\ResourceModel\BlocklistEntry as BlocklistEntryResource;
use SamJUK\SecurityBase\Model\ResourceModel\BlocklistEntry\CollectionFactory;

/**
 * Blocklist Repository
 */
class BlocklistRepository implements BlocklistRepositoryInterface
{
    public function __construct(
        private readonly BlocklistEntryResource $resource,
        private readonly BlocklistEntryFactory $entryFactory,
        private readonly CollectionFactory $collectionFactory,
        private readonly CollectionProcessorInterface $collectionProcessor,
        private readonly SearchResultsInterfaceFactory $searchResultsFactory
    ) {
    }

    /**
     * @inheritdoc
     */
    public function save(BlocklistEntryInterface $entry): BlocklistEntryInterface
    {
        try {
            $this->resource->save($entry);
        } catch (\Exception $e) {
            throw new CouldNotSaveException(
                __('Could not save blocklist entry: %1', $e->getMessage()),
                $e
            );
        }
        return $entry;
    }

    /**
     * @inheritdoc
     */
    public function getById(int $entryId): BlocklistEntryInterface
    {
        $entry = $this->entryFactory->create();
        $this->resource->load($entry, $entryId);
        if (!$entry->getBlocklistId()) {
            throw new NoSuchEntityException(
                __('Blocklist entry with id "%1" does not exist.', $entryId)
            );
        }
        return $entry;
    }

    /**
     * @inheritdoc
     */
    public function getByTypeAndValue(string $type, string $value): BlocklistEntryInterface
    {
        $data = $this->resource->getByTypeAndValue($type, $value);
        if (!$data) {
            throw new NoSuchEntityException(
                __('Blocklist entry with type "%1" and value "%2" does not exist.', $type, $value)
            );
        }
        $entry = $this->entryFactory->create();
        $entry->setData($data);
        return $entry;
    }

    /**
     * @inheritdoc
     */
    public function delete(BlocklistEntryInterface $entry): bool
    {
        try {
            $this->resource->delete($entry);
        } catch (\Exception $e) {
            throw new CouldNotDeleteException(
                __('Could not delete blocklist entry: %1', $e->getMessage()),
                $e
            );
        }
        return true;
    }

    /**
     * @inheritdoc
     */
    public function deleteById(int $entryId): bool
    {
        return $this->delete($this->getById($entryId));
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

    /**
     * @inheritdoc
     */
    public function getActiveByType(string $type): array
    {
        $collection = $this->collectionFactory->create();
        $collection->addTypeFilter($type)->addActiveFilter();
        return $collection->getItems();
    }

    /**
     * @inheritdoc
     */
    public function deleteExpiredEntries(): int
    {
        return $this->resource->deleteExpiredEntries();
    }

    /**
     * @inheritdoc
     */
    public function exportToArray(?string $type = null): array
    {
        $collection = $this->collectionFactory->create();
        if ($type !== null) {
            $collection->addTypeFilter($type);
        }

        $entries = [];
        foreach ($collection as $entry) {
            $entries[] = [
                'type' => $entry->getType(),
                'value' => $entry->getValue(),
                'reason' => $entry->getReason(),
                'source_module' => $entry->getSourceModule(),
                'is_active' => $entry->isActive(),
                'expires_at' => $entry->getExpiresAt(),
            ];
        }

        return [
            'version' => '1.0',
            'exported_at' => date('c'),
            'total_count' => count($entries),
            'entries' => $entries,
        ];
    }

    /**
     * @inheritdoc
     */
    public function importFromArray(array $data, bool $merge = true): int
    {
        $entries = $this->validateImport($data);
        $this->resource->beginTransaction();
        try {
            if (!$merge) {
                foreach ($this->collectionFactory->create() as $entry) {
                    $this->delete($entry);
                }
            }

            foreach ($entries as $row) {
                $this->importEntry($row, $merge);
            }
            $this->resource->commit();
        } catch (\Throwable $e) {
            $this->resource->rollBack();
            throw $e;
        }

        return count($entries);
    }

    private function validateImport(array $data): array
    {
        $entries = $data['entries'] ?? null;
        if (!is_array($entries) || !array_is_list($entries)) {
            throw new \InvalidArgumentException('Expected a list of blocklist entries.');
        }
        if (array_key_exists('total_count', $data) && $data['total_count'] !== count($entries)) {
            throw new \InvalidArgumentException('Blocklist entry count does not match total_count.');
        }

        foreach ($entries as $index => $row) {
            $type = $row['type'] ?? null;
            $value = $row['value'] ?? null;
            if (!is_string($type) || !is_string($value) || trim($value) === '' || mb_strlen($value) > 255) {
                throw new \InvalidArgumentException(sprintf('Invalid type or value in entry %d.', $index + 1));
            }
            $type = strtoupper($type);
            $value = match ($type) {
                BlocklistEntryInterface::TYPE_IP => IpAddress::canonicaliseCidr($value),
                BlocklistEntryInterface::TYPE_EMAIL_DOMAIN => strtolower($value),
                BlocklistEntryInterface::TYPE_USER_AGENT, BlocklistEntryInterface::TYPE_ADDRESS_HASH => $value,
                default => null,
            };
            if ($value === null) {
                throw new \InvalidArgumentException(sprintf('Invalid type or value in entry %d.', $index + 1));
            }
            foreach (['reason' => 500, 'source_module' => 100, 'expires_at' => 19] as $field => $limit) {
                if (isset($row[$field]) && (!is_string($row[$field]) || mb_strlen($row[$field]) > $limit)) {
                    throw new \InvalidArgumentException(sprintf('Invalid %s in entry %d.', $field, $index + 1));
                }
            }
            if (array_key_exists('is_active', $row) && !is_bool($row['is_active'])) {
                throw new \InvalidArgumentException(sprintf('Invalid is_active in entry %d.', $index + 1));
            }
            if (isset($row['expires_at'])) {
                $date = str_contains($row['expires_at'], "\0")
                    ? false
                    : \DateTimeImmutable::createFromFormat('Y-m-d H:i:s', $row['expires_at']);
                if (!$date || $date->format('Y-m-d H:i:s') !== $row['expires_at']) {
                    throw new \InvalidArgumentException(sprintf('Invalid expires_at in entry %d.', $index + 1));
                }
            }
            $entries[$index]['type'] = $type;
            $entries[$index]['value'] = $value;
        }
        return $entries;
    }

    private function importEntry(array $row, bool $merge): void
    {
        $existing = $merge ? $this->resource->getByTypeAndValue($row['type'], $row['value']) : null;
        $entry = $this->entryFactory->create();
        if ($existing !== null) {
            $entry->setData($existing);
        } else {
            $entry->setType($row['type']);
            $entry->setValue($row['value']);
            $entry->setSourceModule($row['source_module'] ?? 'SecurityBase');
        }
        $entry->setReason($row['reason'] ?? $entry->getReason());
        $entry->setIsActive($row['is_active'] ?? true);
        $entry->setExpiresAt($row['expires_at'] ?? null);
        $this->save($entry);
    }
}
