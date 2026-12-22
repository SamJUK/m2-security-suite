<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

use SamJUK\SecurityBase\Model\Config as BaseConfig;

/**
 * Keyed with the per-install secret, so an attacker who can write the manifest table but
 * cannot read the secret cannot forge a matching hash for a modified file.
 */
class FileHasher
{
    private ?string $secret = null;

    public function __construct(
        private readonly BaseConfig $baseConfig
    ) {
    }

    public function hashFile(string $absolutePath): ?string
    {
        if (is_link($absolutePath)) {
            return $this->hashString('symlink:' . (string) readlink($absolutePath));
        }
        if (!is_file($absolutePath) || !is_readable($absolutePath)) {
            return null;
        }
        $hash = @hash_hmac_file('sha256', $absolutePath, $this->secret());
        return $hash === false ? null : $hash;
    }

    public function hashString(string $value): string
    {
        return hash_hmac('sha256', $value, $this->secret());
    }

    private function secret(): string
    {
        return $this->secret ??= $this->baseConfig->getInstallSecret();
    }
}
