<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

use SamJUK\SecurityBase\Api\DeploymentActionInterface;
use SamJUK\SecurityIntegrity\Model\Config;

class ComposerBaseline implements DeploymentActionInterface
{
    private const FILES = [
        'composer.json',
        'composer.lock',
        'vendor/composer/installed.json',
        'vendor/composer/autoload_classmap.php',
        'vendor/composer/autoload_static.php',
    ];

    public function __construct(
        private readonly ManifestBuilder $builder,
        private readonly ManifestStore $store,
        private readonly Config $config
    ) {
    }

    public function apply(): array
    {
        $includes = $this->config->getManifestIncludes();
        $excludes = $this->config->getManifestExcludes();
        $paths = array_values(array_filter(self::FILES, static fn (string $path) =>
            PathMatcher::matchesAny($path, $includes) && !PathMatcher::matchesAny($path, $excludes)));
        $entries = $this->builder->collect($paths, $excludes);
        if (!$paths || $this->builder->getUnreadable() || array_diff($paths, array_keys($entries))) {
            throw new \RuntimeException('Check the watched Composer files before refreshing the baseline.');
        }
        foreach ($paths as $path) {
            if (!$this->store->getEntry($path)) {
                throw new \RuntimeException('Establish and review the initial file manifest before deploying.');
            }
        }
        $this->store->replace(array_intersect_key($entries, array_flip($paths)), $paths);
        return $paths;
    }
}
