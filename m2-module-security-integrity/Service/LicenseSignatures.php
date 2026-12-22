<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

/**
 * Sansec found backdoors hidden in License.php / LicenseApi.php of extensions from three
 * vendors (April 2025). A licence check has no reason to eval, decode or fetch code.
 */
class LicenseSignatures
{
    public const FILENAME = '/licen[cs]e[^\/]*\.php$/i';

    private const PATTERNS = [
        'eval' => '/\beval\s*\(/i',
        'base64_decode' => '/\bbase64_decode\s*\(/i',
        'gzinflate' => '/\bgzinflate\s*\(/i',
        'str_rot13' => '/\bstr_rot13\s*\(/i',
        'remote_fetch' => '/\bfile_get_contents\s*\(\s*[\'"]https?:/i',
    ];

    public static function isLicenseFile(string $path): bool
    {
        return (bool) preg_match(self::FILENAME, basename($path));
    }

    /** @return string[] names of the signatures found */
    public static function match(string $content): array
    {
        $found = [];
        foreach (self::PATTERNS as $name => $pattern) {
            if (preg_match($pattern, $content)) {
                $found[] = $name;
            }
        }
        return $found;
    }
}
