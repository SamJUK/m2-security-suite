<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

use SamJUK\SecurityBase\Model\Severity;

class SeverityPolicy
{
    private const ALWAYS_CRITICAL = [
        'app/etc/*',
        '**/.htaccess',
        '.htaccess',
        '**/.user.ini',
        '.user.ini',
        'index.php',
        'pub/*.php',
        'bin/magento',
        'vendor/autoload.php',
        'vendor/composer/autoload_*.php',
        'vendor/composer/ClassLoader.php',
    ];

    private const COMPOSER_STATE = ['composer.json', 'composer.lock', 'vendor/composer/installed.json'];

    public static function forFile(string $path, string $kind): string
    {
        if (PathMatcher::matchesAny($path, self::ALWAYS_CRITICAL)) {
            return Severity::CRITICAL;
        }
        if (in_array($path, self::COMPOSER_STATE, true)) {
            return Severity::HIGH;
        }
        if (str_starts_with($path, 'vendor/') && preg_match('/\.(php|phtml)$/', $path)) {
            return $kind === DriftStore::KIND_CHANGED ? Severity::CRITICAL : Severity::HIGH;
        }
        return Severity::HIGH;
    }
}
