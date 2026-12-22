<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Provider;

use Magento\Framework\App\DeploymentConfig\Reader;
use Magento\Framework\Config\File\ConfigFilePool;
use SamJUK\SecurityAudit\Api\SnapshotProviderInterface;

/**
 * The modules map in app/etc/config.php, read from disk on every call.
 */
class ModuleStateProvider implements SnapshotProviderInterface
{
    public const TYPE = 'module_state';

    public function __construct(
        private readonly Reader $reader
    ) {
    }

    public function getType(): string
    {
        return self::TYPE;
    }

    public function snapshot(array $entityIds = []): iterable
    {
        $modules = (array) ($this->reader->load(ConfigFilePool::APP_CONFIG)['modules'] ?? []);
        if ($entityIds) {
            $modules = array_intersect_key($modules, array_flip($entityIds));
        }
        ksort($modules, SORT_STRING);
        foreach ($modules as $name => $enabled) {
            yield (string) $name => ['module' => (string) $name, 'enabled' => (int) $enabled];
        }
    }

    public function describe(array $canonical): string
    {
        return sprintf('Module %s in app/etc/config.php', $canonical['module'] ?? '?');
    }
}
