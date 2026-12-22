<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

class ExecutableDetector
{
    public const HEAD_BYTES = 512;

    private const EXECUTABLE_NAME = '/\.(?:php\d*|phtml|phar|pht|phpt|phps|pgif|cgi|pl|sh)$/i';

    /**
     * `<?php` must be followed by whitespace to parse. A bare `<?=` shows up in compressed
     * image data often enough to matter, so it only counts before a variable, a call or a
     * backtick.
     */
    public const PHP_TAG = '/<\?php(?=\s|$)|<\?=\s*(?:\$[a-z_]|[a-z_][a-z0-9_\\\\]*\s*\(|`)/i';

    public function byName(string $relativePath): ?string
    {
        $name = strtolower(basename($relativePath));
        return match (true) {
            $name === '.user.ini' => 'user_ini',
            str_ends_with($name, '.htaccess') => 'htaccess',
            (bool) preg_match(self::EXECUTABLE_NAME, $name) => 'executable_extension',
            str_ends_with($name, '.ini') && str_starts_with($relativePath, 'pub/') => 'ini',
            default => null,
        };
    }

    public function byContent(string $head): ?string
    {
        return match (true) {
            str_starts_with($head, '#!/') => 'shebang',
            (bool) preg_match(self::PHP_TAG, $head) => 'php_tag',
            stripos($head, '__halt_compiler') !== false => 'phar_stub',
            default => null,
        };
    }

    /**
     * Printable ASCII kept, everything else as \xNN, so the event can be read and never
     * carries raw bytes into a mail or the admin.
     */
    public static function printable(string $bytes): string
    {
        return (string) preg_replace_callback(
            '/[^\x20-\x7e]/',
            fn (array $match) => sprintf('\\x%02x', ord($match[0])),
            $bytes
        );
    }
}
