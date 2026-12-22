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
 * Database email templates (Marketing > Email Templates). Templates still served from module and
 * theme files are not here; the config pointers that select a template are in the config type.
 */
class EmailTemplateProvider implements SnapshotProviderInterface, ContentProviderInterface
{
    public const TYPE = 'email_template';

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
            ->from($this->resource->getTableName('email_template'), [
                'template_id', 'template_code', 'template_subject', 'template_text', 'template_styles', 'template_type',
                'template_sender_name', 'template_sender_email', 'orig_template_code',
            ])
            ->order('template_id');
        if ($entityIds) {
            $select->where('template_id IN (?)', array_map('intval', $entityIds));
        }

        foreach ($connection->fetchAll($select) as $row) {
            $text = (string) $row['template_text'];
            $styles = (string) $row['template_styles'];
            $row['template_text'] = $this->secrets->hash($text);
            $row['template_styles'] = $this->secrets->hash($styles);
            yield (string) $row['template_id'] => $row + [
                'template_text_length' => strlen($text),
                'template_styles_length' => strlen($styles),
            ];
        }
    }

    public function content(array $entityIds): array
    {
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()
                ->from($this->resource->getTableName('email_template'), ['template_id', 'template_subject', 'template_text', 'template_styles'])
                ->where('template_id IN (?)', array_map('intval', $entityIds))
        );
        $content = [];
        foreach ($rows as $row) {
            $id = (string) $row['template_id'];
            unset($row['template_id']);
            $content[$id] = $row;
        }
        return $content;
    }

    public function getContentContext(): string
    {
        return ContentSignatures::CONTEXT_EMAIL;
    }

    public function describe(array $canonical): string
    {
        return sprintf("Email template '%s' (id %s)", $canonical['template_code'] ?? '?', $canonical['template_id'] ?? '?');
    }
}
