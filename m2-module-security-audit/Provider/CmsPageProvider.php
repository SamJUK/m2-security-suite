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
 * Content is hashed; the layout XML columns and the selected layout update file are kept as
 * written, since they are a known persistence spot and usually empty. Keyed on page_id, so
 * Adobe Commerce content staging (row_id versions) is not handled.
 */
class CmsPageProvider implements SnapshotProviderInterface, ContentProviderInterface
{
    public const TYPE = 'cms_page';

    private const COLUMNS = [
        'page_id', 'identifier', 'title', 'is_active', 'page_layout', 'content_heading', 'content',
        'layout_update_xml', 'custom_layout_update_xml', 'layout_update_selected', 'custom_theme',
        'custom_root_template', 'custom_theme_from', 'custom_theme_to',
    ];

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
            ->from($this->resource->getTableName('cms_page'), self::COLUMNS)
            ->order('page_id');
        if ($entityIds) {
            $select->where('page_id IN (?)', array_map('intval', $entityIds));
        }
        $pages = $connection->fetchAll($select);
        if (!$pages) {
            return;
        }

        $stores = AclRoleProvider::group($connection->fetchAll(
            $connection->select()
                ->from($this->resource->getTableName('cms_page_store'), ['page_id', 'store_id'])
                ->where('page_id IN (?)', array_map('intval', array_column($pages, 'page_id')))
        ), 'page_id', 'store_id');

        foreach ($pages as $page) {
            $id = (string) $page['page_id'];
            $content = (string) $page['content'];
            $page['content'] = $this->secrets->hash($content);
            yield $id => $page + [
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
                ->from($this->resource->getTableName('cms_page'), ['page_id', 'content', 'layout_update_xml', 'custom_layout_update_xml'])
                ->where('page_id IN (?)', array_map('intval', $entityIds))
        );
        $content = [];
        foreach ($rows as $row) {
            $id = (string) $row['page_id'];
            unset($row['page_id']);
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
        return sprintf("CMS page '%s' (id %s)", $canonical['identifier'] ?? '?', $canonical['page_id'] ?? '?');
    }
}
