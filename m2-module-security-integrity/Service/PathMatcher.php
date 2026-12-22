<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

/**
 * Globs over paths relative to the Magento root: `*` and `?` stay inside one directory,
 * `**` crosses directories, `[0-9]` is a character class. A pattern ending in `/` matches
 * everything below that directory.
 */
class PathMatcher
{
    /** @var array<string, string> */
    private static array $regexCache = [];

    public static function matches(string $path, string $glob): bool
    {
        return (bool) preg_match(self::toRegex($glob), $path);
    }

    /** @param string[] $globs */
    public static function matchesAny(string $path, array $globs): bool
    {
        foreach ($globs as $glob) {
            if (self::matches($path, $glob)) {
                return true;
            }
        }
        return false;
    }

    /** @param string[] $dirs */
    public static function isUnder(string $path, array $dirs): bool
    {
        foreach ($dirs as $dir) {
            $dir = trim($dir, '/');
            if ($dir === '' || $path === $dir || str_starts_with($path, $dir . '/')) {
                return true;
            }
        }
        return false;
    }

    /**
     * The directory a glob can be expanded from without walking anything above it.
     */
    public static function staticPrefix(string $glob): string
    {
        $wildcard = strcspn($glob, '*?[');
        if ($wildcard === strlen($glob)) {
            return $glob;
        }
        $slash = strrpos(substr($glob, 0, $wildcard), '/');
        return $slash === false ? '' : substr($glob, 0, $slash);
    }

    public static function hasWildcard(string $glob): bool
    {
        return strcspn($glob, '*?[') !== strlen($glob);
    }

    public static function toRegex(string $glob): string
    {
        $key = $glob;
        if (isset(self::$regexCache[$key])) {
            return self::$regexCache[$key];
        }

        $glob = ltrim($glob, '/');
        $suffix = '';
        if (str_ends_with($glob, '/')) {
            $suffix = '(?:/.*)?';
            $glob = rtrim($glob, '/');
        }

        $regex = '';
        $length = strlen($glob);
        for ($i = 0; $i < $length; $i++) {
            $char = $glob[$i];
            if ($char === '*' && ($glob[$i + 1] ?? '') === '*') {
                $i++;
                if (($glob[$i + 1] ?? '') === '/') {
                    $i++;
                    $regex .= '(?:.*/)?';
                } else {
                    $regex .= '.*';
                }
            } elseif ($char === '*') {
                $regex .= '[^/]*';
            } elseif ($char === '?') {
                $regex .= '[^/]';
            } elseif ($char === '[' && ($close = strpos($glob, ']', $i + 1)) !== false) {
                $class = substr($glob, $i + 1, $close - $i - 1);
                $regex .= '[' . str_replace(['\\', '/'], ['\\\\', ''], $class) . ']';
                $i = $close;
            } else {
                $regex .= preg_quote($char, '#');
            }
        }

        return self::$regexCache[$key] = '#^' . $regex . $suffix . '$#';
    }
}
