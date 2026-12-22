<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Service;

use Magento\Framework\Encryption\EncryptorInterface;
use SamJUK\SecurityBase\Model\Config as BaseConfig;

/**
 * Keyed with the per-install secret: a change is visible, the value is not, and an attacker
 * with SQL write but no file read cannot forge a matching snapshot.
 */
class SecretHasher
{
    public const PREFIX = 'hmac:';
    public const UNDECRYPTABLE = 'hmac-raw:';

    public function __construct(
        private readonly BaseConfig $baseConfig,
        private readonly EncryptorInterface $encryptor
    ) {
    }

    public function hash(mixed $value): ?string
    {
        if ($value === null || $value === '') {
            return $value;
        }
        return self::PREFIX . $this->hmac((string) $value);
    }

    /**
     * Columns Magento re-encrypts with a fresh nonce on every save: hash the plaintext, or a
     * row rewritten by an ordinary save would look changed. Values that do not decrypt (plain
     * text written by SQL) are hashed as stored and flagged.
     */
    public function hashEncrypted(mixed $value): ?string
    {
        if ($value === null || $value === '') {
            return $value;
        }
        try {
            $plain = (string) $this->encryptor->decrypt((string) $value);
        } catch (\Throwable) {
            $plain = '';
        }
        return $plain !== ''
            ? self::PREFIX . $this->hmac($plain)
            : self::UNDECRYPTABLE . $this->hmac((string) $value);
    }

    private function hmac(string $value): string
    {
        return substr(hash_hmac('sha256', $value, $this->baseConfig->getInstallSecret()), 0, 24);
    }
}
