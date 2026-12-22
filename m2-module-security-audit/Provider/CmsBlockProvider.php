<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Provider;

use Magento\Framework\App\ResourceConnection;
use SamJUK\SecurityAudit\Api\ContentProviderInterface;
use SamJUK\SecurityAudit\Api\SnapshotProviderInterface;
use SamJUK\SecurityBase\Service\ContentSignatures;
use SamJUK\SecurityAudit\Service\SecretHasher;

/**
 * Keyed on block_id. Adobe Commerce content staging (row_id versions) is not handled.
 */
class CmsBlockProvider implements SnapshotProviderInterface, ContentProviderInterface
{
    public const TYPE = 'cms_block';

    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly SecretHasher $secrets
    ) {
    }

    public function getType(): string
    {
        return self::TYPE;
    }

    public function snapshot(array $entityIds = []): iterable
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->from($this->resource->getTableName('cms_block'), ['block_id', 'identifier', 'title', 'is_active', 'content'])
            ->order('block_id');
        if ($entityIds) {
            $select->where('block_id IN (?)', array_map('intval', $entityIds));
        }
        $blocks = $connection->fetchAll($select);
        if (!$blocks) {
            return;
        }

        $stores = AclRoleProvider::group($connection->fetchAll(
            $connection->select()
                ->from($this->resource->getTableName('cms_block_store'), ['block_id', 'store_id'])
                ->where('block_id IN (?)', array_map('intval', array_column($blocks, 'block_id')))
        ), 'block_id', 'store_id');

        foreach ($blocks as $block) {
            $id = (string) $block['block_id'];
            $content = (string) $block['content'];
            yield $id => [
                'block_id' => $id,
                'identifier' => $block['identifier'],
                'title' => $block['title'],
                'is_active' => $block['is_active'],
                'content' => $this->secrets->hash($content),
                'content_length' => strlen($content),
                'store_ids' => $stores[$id] ?? [],
            ];
        }
    }

    public function content(array $entityIds): array
    {
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()
                ->from($this->resource->getTableName('cms_block'), ['block_id', 'content'])
                ->where('block_id IN (?)', array_map('intval', $entityIds))
        );
        $content = [];
        foreach ($rows as $row) {
            $id = (string) $row['block_id'];
            unset($row['block_id']);
            $content[$id] = $row;
        }
        return $content;
    }

    public function getContentContext(): string
    {
        return ContentSignatures::CONTEXT_HTML;
    }

    public function describe(array $canonical): string
    {
        return sprintf("CMS block '%s' (id %s)", $canonical['identifier'] ?? '?', $canonical['block_id'] ?? '?');
    }
}
