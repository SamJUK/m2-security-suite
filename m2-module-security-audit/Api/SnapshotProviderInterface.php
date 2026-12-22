<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Api;

/**
 * Reads one kind of entity straight from the database, so rows written by direct SQL are seen.
 * Secrets must come back as SecretHasher output, never raw.
 */
interface SnapshotProviderInterface
{
    public function getType(): string;

    /**
     * @param string[] $entityIds empty for every entity
     * @return iterable<string, array> entity id => canonical state
     */
    public function snapshot(array $entityIds = []): iterable;

    public function describe(array $canonical): string;
}
