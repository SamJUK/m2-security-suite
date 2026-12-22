<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

/**
 * One upload's validate callback: Uploader::_validateFile() hands it the temporary path,
 * which is the only pre-write view of the file the public API gives.
 */
class UploadCheck
{
    private bool $flagged = false;

    public function __construct(
        private readonly UploadGuard $guard,
        private readonly string $extension,
        private readonly ?string $name,
        private readonly string $destination
    ) {
    }

    public function validate(string $tmpPath): void
    {
        $this->flagged = $this->guard->checkTemporary($tmpPath, $this->extension, $this->name, $this->destination);
    }

    public function isFlagged(): bool
    {
        return $this->flagged;
    }
}
