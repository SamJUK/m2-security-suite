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
 * Database layout updates, merged into every page render for the linked store and theme. Widget
 * instances write these, and so does an attacker adding a checkout_cart_index backdoor.
 * Links are "store_id/theme_id", with "/temporary" for is_temporary rows (not rendered).
 */
class LayoutUpdateProvider implements SnapshotProviderInterface, ContentProviderInterface
{
    public const TYPE = 'layout_update';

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
            ->from($this->resource->getTableName('layout_update'), ['layout_update_id', 'handle', 'xml', 'sort_order'])
            ->order('layout_update_id');
        if ($entityIds) {
            $select->where('layout_update_id IN (?)', array_map('intval', $entityIds));
        }
        $updates = $connection->fetchAll($select);
        if (!$updates) {
            return;
        }

        $links = [];
        $rows = $connection->fetchAll(
            $connection->select()
                ->from($this->resource->getTableName('layout_link'), ['layout_update_id', 'store_id', 'theme_id', 'is_temporary'])
                ->where('layout_update_id IN (?)', array_map('intval', array_column($updates, 'layout_update_id')))
        );
        foreach ($rows as $row) {
            $links[(string) $row['layout_update_id']][] = $row['store_id'] . '/' . $row['theme_id'] . ($row['is_temporary'] ? '/temporary' : '');
        }

        foreach ($updates as $update) {
            $id = (string) $update['layout_update_id'];
            $xml = (string) $update['xml'];
            $updateLinks = $links[$id] ?? [];
            sort($updateLinks, SORT_NATURAL);
            yield $id => [
                'layout_update_id' => $id,
                'handle' => $update['handle'],
                'sort_order' => $update['sort_order'],
                'xml' => $this->secrets->hash($xml),
                'xml_length' => strlen($xml),
                'links' => $updateLinks,
            ];
        }
    }

    public function content(array $entityIds): array
    {
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()
                ->from($this->resource->getTableName('layout_update'), ['layout_update_id', 'xml'])
                ->where('layout_update_id IN (?)', array_map('intval', $entityIds))
        );
        $content = [];
        foreach ($rows as $row) {
            $id = (string) $row['layout_update_id'];
            unset($row['layout_update_id']);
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
        return sprintf("Layout update '%s' (id %s)", $canonical['handle'] ?? '?', $canonical['layout_update_id'] ?? '?');
    }
}
