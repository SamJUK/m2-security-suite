<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Plugin;

use Magento\Framework\Api\Uploader;
use SamJUK\SecurityIntegrity\Service\UploadGuard;

class ApiUploaderNames
{
    public function __construct(
        private readonly UploadGuard $guard
    ) {
    }

    public function beforeProcessFileAttributes(Uploader $subject, $fileAttributes): ?array
    {
        if (is_array($fileAttributes) && isset($fileAttributes['tmp_name'], $fileAttributes['name'])) {
            $this->guard->rememberName((string) $fileAttributes['tmp_name'], (string) $fileAttributes['name']);
        }
        return null;
    }
}
