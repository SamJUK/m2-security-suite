<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Service;

use SamJUK\SecurityAudit\Api\SnapshotProviderInterface;

class Registry
{
    /** @var array<string, SnapshotProviderInterface> */
    private array $providers = [];

    /**
     * @param SnapshotProviderInterface[] $providers
     * @param array<string, string> $severities entity type => drift severity
     */
    public function __construct(
        array $providers = [],
        private readonly array $severities = []
    ) {
        foreach ($providers as $provider) {
            if (!$provider instanceof SnapshotProviderInterface) {
                throw new \InvalidArgumentException(get_debug_type($provider) . ' is not a snapshot provider');
            }
            $this->providers[$provider->getType()] = $provider;
        }
    }

    /**
     * @return array<string, SnapshotProviderInterface>
     */
    public function all(?string $type = null): array
    {
        return $type === null ? $this->providers : [$type => $this->get($type)];
    }

    public function get(string $type): SnapshotProviderInterface
    {
        return $this->providers[$type] ?? throw new \InvalidArgumentException(sprintf(
            'Unknown audit type "%s", expected one of %s',
            $type,
            implode(', ', array_keys($this->providers))
        ));
    }

    public function getSeverity(string $type): ?string
    {
        return isset($this->severities[$type]) ? strtoupper($this->severities[$type]) : null;
    }
}
