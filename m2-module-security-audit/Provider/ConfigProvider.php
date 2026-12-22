<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Provider;

use Magento\Framework\App\ResourceConnection;
use SamJUK\SecurityAudit\Api\ContentProviderInterface;
use SamJUK\SecurityAudit\Api\SnapshotProviderInterface;
use SamJUK\SecurityAudit\Model\Config;
use SamJUK\SecurityBase\Service\ContentSignatures;
use SamJUK\SecurityAudit\Service\SecretHasher;

/**
 * core_config_data rows on watched paths, keyed scope|scope_id|path so an INSERT at a new
 * scope or a DELETE+INSERT shows up. Values in env.php/config.php are not read.
 */
class ConfigProvider implements SnapshotProviderInterface, ContentProviderInterface
{
    public const TYPE = 'config';

    private const SENSITIVE_PATH = '/password|passwd|secret|token|api_?key|private_?key|access_?key|signature/i';
    private const ENCRYPTED_VALUE = '/^\d+:\d+:\S+$/';
    private const MARKUP_PATH = '~^design/(head|footer)/~';

    /** @var string[]|null */
    private ?array $regexes = null;

    /**
     * @param string[] $patterns SQL LIKE patterns
     */
    public function __construct(
        private readonly ResourceConnection $resource,
        private readonly SecretHasher $secrets,
        private readonly Config $config,
        private readonly array $patterns = []
    ) {
    }

    public function getType(): string
    {
        return self::TYPE;
    }

    public static function entityId(string $scope, int|string $scopeId, string $path): string
    {
        return $scope . '|' . (int) $scopeId . '|' . $path;
    }

    /**
     * @return string[]
     */
    public function getPatterns(): array
    {
        return array_values(array_unique(array_merge(array_values($this->patterns), $this->config->getExtraConfigPatterns())));
    }

    public function watches(string $path): bool
    {
        $this->regexes ??= array_map([self::class, 'likeToRegex'], $this->getPatterns());
        foreach ($this->regexes as $regex) {
            if (preg_match($regex, $path)) {
                return true;
            }
        }
        return false;
    }

    public static function likeToRegex(string $pattern): string
    {
        return '/^' . str_replace(['%', '_'], ['.*', '.'], preg_quote($pattern, '/')) . '$/i';
    }

    public function snapshot(array $entityIds = []): iterable
    {
        $connection = $this->resource->getConnection();
        $select = $connection->select()
            ->from($this->resource->getTableName('core_config_data'), ['scope', 'scope_id', 'path', 'value'])
            ->order(['path', 'scope', 'scope_id']);

        $wanted = [];
        if ($entityIds) {
            foreach ($entityIds as $entityId) {
                $path = explode('|', (string) $entityId, 3)[2] ?? '';
                if ($path !== '' && $this->watches($path)) {
                    $wanted[(string) $entityId] = $path;
                }
            }
            if (!$wanted) {
                return;
            }
            $select->where('path IN (?)', array_values(array_unique($wanted)));
        } else {
            $patterns = $this->getPatterns();
            if (!$patterns) {
                return;
            }
            $select->where(implode(' OR ', array_map(
                fn (string $pattern) => $connection->quoteInto('path LIKE ?', $pattern),
                $patterns
            )));
        }

        foreach ($connection->fetchAll($select) as $row) {
            $id = self::entityId((string) $row['scope'], $row['scope_id'], (string) $row['path']);
            if ($wanted && !isset($wanted[$id])) {
                continue;
            }
            yield $id => [
                'scope' => $row['scope'],
                'scope_id' => $row['scope_id'],
                'path' => $row['path'],
                'value' => $this->value((string) $row['path'], $row['value']),
            ];
        }
    }

    /**
     * Only design/head/* and design/footer/* values are markup (head includes, footer HTML).
     */
    public function content(array $entityIds): array
    {
        $connection = $this->resource->getConnection();
        $content = [];
        foreach ($entityIds as $entityId) {
            [$scope, $scopeId, $path] = explode('|', (string) $entityId, 3) + [null, null, ''];
            if (!preg_match(self::MARKUP_PATH, (string) $path)) {
                continue;
            }
            $value = $connection->fetchOne(
                $connection->select()
                    ->from($this->resource->getTableName('core_config_data'), ['value'])
                    ->where('scope = ?', $scope)
                    ->where('scope_id = ?', (int) $scopeId)
                    ->where('path = ?', $path)
            );
            if ($value !== false) {
                $content[(string) $entityId] = ['value' => $value];
            }
        }
        return $content;
    }

    public function getContentContext(): string
    {
        return ContentSignatures::CONTEXT_HTML;
    }

    public function describe(array $canonical): string
    {
        return sprintf('Config %s [%s %s]', $canonical['path'] ?? '?', $canonical['scope'] ?? '?', $canonical['scope_id'] ?? '?');
    }

    private function value(string $path, ?string $value): ?string
    {
        if ($value === null || $value === '') {
            return $value;
        }
        if (preg_match(self::ENCRYPTED_VALUE, $value)) {
            return $this->secrets->hashEncrypted($value);
        }
        return preg_match(self::SENSITIVE_PATH, $path) ? $this->secrets->hash($value) : $value;
    }
}
