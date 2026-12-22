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
 * Widget instance with its page groups and the layout_update rows each group generated.
 */
class WidgetInstanceProvider implements SnapshotProviderInterface, ContentProviderInterface
{
    public const TYPE = 'widget_instance';

    private const PAGE_COLUMNS = ['page_id', 'instance_id', 'page_group', 'layout_handle', 'block_reference', 'page_for', 'entities', 'page_template'];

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
            ->from(
                $this->resource->getTableName('widget_instance'),
                ['instance_id', 'instance_type', 'theme_id', 'title', 'store_ids', 'widget_parameters', 'sort_order']
            )
            ->order('instance_id');
        if ($entityIds) {
            $select->where('instance_id IN (?)', array_map('intval', $entityIds));
        }
        $instances = $connection->fetchAll($select);
        if (!$instances) {
            return;
        }

        $pages = $this->pages(array_map('intval', array_column($instances, 'instance_id')));
        foreach ($instances as $instance) {
            $id = (string) $instance['instance_id'];
            $parameters = (string) $instance['widget_parameters'];
            $storeIds = array_values(array_filter(explode(',', (string) $instance['store_ids']), 'strlen'));
            sort($storeIds, SORT_NATURAL);
            yield $id => [
                'instance_id' => $id,
                'instance_type' => $instance['instance_type'],
                'theme_id' => $instance['theme_id'],
                'title' => $instance['title'],
                'store_ids' => $storeIds,
                'widget_parameters' => $this->secrets->hash($parameters),
                'widget_parameters_length' => strlen($parameters),
                'sort_order' => $instance['sort_order'],
                'pages' => $pages[$id] ?? [],
            ];
        }
    }

    public function content(array $entityIds): array
    {
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()
                ->from($this->resource->getTableName('widget_instance'), ['instance_id', 'widget_parameters'])
                ->where('instance_id IN (?)', array_map('intval', $entityIds))
        );
        $content = [];
        foreach ($rows as $row) {
            $id = (string) $row['instance_id'];
            $parameters = json_decode((string) $row['widget_parameters'], true);
            // Decoded, so escaped slashes in URLs do not hide them.
            $content[$id] = ['widget_parameters' => is_array($parameters)
                ? implode("\n", self::flatten($parameters))
                : $row['widget_parameters']];
        }
        return $content;
    }

    private static function flatten(array $values): array
    {
        $flat = [];
        array_walk_recursive($values, function ($value) use (&$flat) {
            $flat[] = (string) $value;
        });
        return $flat;
    }

    public function getContentContext(): string
    {
        return ContentSignatures::CONTEXT_HTML;
    }

    public function describe(array $canonical): string
    {
        return sprintf("Widget '%s' (id %s, %s)", $canonical['title'] ?? '?', $canonical['instance_id'] ?? '?', $canonical['instance_type'] ?? '?');
    }

    /**
     * @return string[]
     */
    public static function layoutUpdateIds(?array $canonical): array
    {
        return array_merge([], ...array_values(array_column($canonical['pages'] ?? [], 'layout_update_ids')));
    }

    private function pages(array $instanceIds): array
    {
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()
                ->from($this->resource->getTableName('widget_instance_page'), self::PAGE_COLUMNS)
                ->where('instance_id IN (?)', $instanceIds)
                ->order('page_id')
        );
        if (!$rows) {
            return [];
        }
        $layouts = AclRoleProvider::group($connection->fetchAll(
            $connection->select()
                ->from($this->resource->getTableName('widget_instance_page_layout'), ['page_id', 'layout_update_id'])
                ->where('page_id IN (?)', array_map('intval', array_column($rows, 'page_id')))
        ), 'page_id', 'layout_update_id');

        $pages = [];
        foreach ($rows as $row) {
            $pageId = (string) $row['page_id'];
            $instanceId = (string) $row['instance_id'];
            unset($row['instance_id']);
            $pages[$instanceId][$pageId] = $row + ['layout_update_ids' => $layouts[$pageId] ?? []];
        }
        return $pages;
    }
}
