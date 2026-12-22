<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

class UploadInspector
{
    public const READ_BYTES = 65536;

    public const REASON_BLOCKED_EXTENSION = 'blocked_extension';
    public const REASON_DOUBLE_EXTENSION = 'double_extension';
    public const REASON_MAGIC_MISMATCH = 'magic_mismatch';
    public const REASON_PHP_CODE = 'php_code';
    public const REASON_PHAR_STUB = 'phar_stub';
    public const REASON_SVG_SCRIPT = 'svg_script';
    public const REASON_ARCHIVE_EXECUTABLE = 'archive_executable';

    private const IMAGE_EXTENSIONS = ['png' => 'png', 'jpg' => 'jpeg', 'jpeg' => 'jpeg', 'jpe' => 'jpeg', 'gif' => 'gif', 'webp' => 'webp'];

    /**
     * Only the extensions a web server hands to an interpreter. `.pl` and `.sh` inside a name
     * are left alone: `sklep.pl.png` is a Polish shop logo, not a Perl script.
     */
    private const INNER_EXECUTABLE = '/^(?:php\d*|phtml|phar|pht|phpt|phps|pgif|cgi)$/';

    private const SVG_ACTIVE = '/<script\b|\son[a-z]+\s*=|javascript\s*:|<foreignObject\b/i';

    /**
     * @param string[] $blocked
     * @return string[]
     */
    public function inspectName(string $name, array $blocked): array
    {
        $parts = explode('.', strtolower(basename(trim($name))));
        if (count($parts) < 2) {
            return [];
        }
        $reasons = [];
        $extension = (string) end($parts);
        if (in_array($extension, $blocked, true)) {
            $reasons[] = self::REASON_BLOCKED_EXTENSION;
        }
        foreach (array_slice($parts, 1, -1) as $inner) {
            if (preg_match(self::INNER_EXECUTABLE, $inner)) {
                $reasons[] = self::REASON_DOUBLE_EXTENSION;
                break;
            }
        }
        return $reasons;
    }

    /**
     * @param string $head the first READ_BYTES of the file
     * @param string[] $archiveEntries names inside a ZIP/PHAR container, when it is one
     * @return string[]
     */
    public function inspectContent(string $extension, string $head, array $archiveEntries = []): array
    {
        $extension = strtolower($extension);
        $detected = self::sniff($head);
        $reasons = [];

        if (isset(self::IMAGE_EXTENSIONS[$extension]) && !in_array($detected, self::IMAGE_EXTENSIONS, true)) {
            $reasons[] = self::REASON_MAGIC_MISMATCH;
        }
        if (preg_match(ExecutableDetector::PHP_TAG, $head)) {
            $reasons[] = self::REASON_PHP_CODE;
        }
        if (stripos($head, '__halt_compiler') !== false) {
            $reasons[] = self::REASON_PHAR_STUB;
        }
        if (($extension === 'svg' || $detected === 'svg') && preg_match(self::SVG_ACTIVE, $head)) {
            $reasons[] = self::REASON_SVG_SCRIPT;
        }
        foreach ($archiveEntries as $entry) {
            if (str_starts_with($entry, '.phar/') || (new ExecutableDetector())->byName($entry) !== null) {
                $reasons[] = self::REASON_ARCHIVE_EXECUTABLE;
                break;
            }
        }
        return $reasons;
    }

    public static function sniff(string $head): string
    {
        return match (true) {
            str_starts_with($head, "\x89PNG\r\n\x1a\n") => 'png',
            str_starts_with($head, "\xFF\xD8\xFF") => 'jpeg',
            str_starts_with($head, 'GIF87a'), str_starts_with($head, 'GIF89a') => 'gif',
            str_starts_with($head, 'RIFF') && substr($head, 8, 4) === 'WEBP' => 'webp',
            str_starts_with($head, "PK\x03\x04") => 'zip',
            str_starts_with($head, '%PDF-') => 'pdf',
            (bool) preg_match('/^\s*(?:<\?xml[^>]*>\s*)?(?:<!--.*?-->\s*)*(?:<!DOCTYPE[^>]*>\s*)?<svg\b/is', $head) => 'svg',
            (bool) preg_match('/^\s*<\?php/i', $head) => 'php',
            default => 'unknown',
        };
    }
}
