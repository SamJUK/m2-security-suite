<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Api;

/**
 * A snapshot provider whose entities hold markup worth scanning for skimmer signatures. The
 * snapshot only keeps a keyed hash of that markup, so the raw text is read again on demand.
 */
interface ContentProviderInterface
{
    /**
     * @param string[] $entityIds
     * @return array<string, array<string, ?string>> entity id => field => raw text
     */
    public function content(array $entityIds): array;

    /**
     * @return string ContentSignatures::CONTEXT_*
     */
    public function getContentContext(): string;
}
