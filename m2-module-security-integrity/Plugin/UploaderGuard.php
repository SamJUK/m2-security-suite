<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Plugin;

use Magento\Framework\File\Uploader;
use SamJUK\SecurityIntegrity\Service\UploadCheck;
use SamJUK\SecurityIntegrity\Service\UploadGuard;

/**
 * Content and extension are checked before the move, through a validate callback, so block
 * mode never lets the file reach its destination. Double extensions are checked on the stored
 * name after the move; block mode deletes that file again.
 */
class UploaderGuard
{
    private const CALLBACK = 'samjuk_security_integrity';

    /** @var \WeakMap<Uploader, UploadCheck> */
    private \WeakMap $checks;

    public function __construct(
        private readonly UploadGuard $guard
    ) {
        $this->checks = new \WeakMap();
    }

    public function beforeSave(Uploader $subject, $destinationFolder, $newFileName = null): ?array
    {
        if (!$this->guard->isEnabled()) {
            $subject->removeValidateCallback(self::CALLBACK);
            return null;
        }
        $check = new UploadCheck(
            $this->guard,
            (string) $subject->getFileExtension(),
            $newFileName !== null ? (string) $newFileName : null,
            (string) $destinationFolder
        );
        $this->checks[$subject] = $check;
        $subject->addValidateCallback(self::CALLBACK, $check, 'validate');
        return null;
    }

    public function afterSave(Uploader $subject, $result)
    {
        $check = $this->checks[$subject] ?? null;
        unset($this->checks[$subject]);
        if (!is_array($result) || empty($result['file']) || !$this->guard->isEnabled() || $check?->isFlagged()) {
            return $result;
        }
        $this->guard->checkStored(
            rtrim((string) ($result['path'] ?? ''), '/') . '/' . ltrim((string) $result['file'], '/'),
            (string) ($result['name'] ?? '')
        );
        return $result;
    }
}
