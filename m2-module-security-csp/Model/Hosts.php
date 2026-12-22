<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Model;

class Hosts
{
    /**
     * The list entry the host equals or is a subdomain of. Entries may be written "*.example.com".
     *
     * @param string[] $list
     */
    public static function match(string $host, array $list): ?string
    {
        $host = strtolower($host);
        if ($host === '') {
            return null;
        }
        foreach ($list as $entry) {
            $entry = strtolower(preg_replace('~^\*\.~', '', trim($entry)) ?? '');
            if ($entry !== '' && ($host === $entry || str_ends_with($host, '.' . $entry))) {
                return $entry;
            }
        }
        return null;
    }

    /**
     * Drops query string and fragment: reset tokens and admin keys must not reach alerts.
     */
    public static function withoutQuery(string $uri): string
    {
        return (string) preg_replace('~[?#].*$~s', '', $uri);
    }

    /**
     * "/checkout/", "/women.html", "/" for "", "checkout", "women.html".
     */
    public static function route(string $path): string
    {
        $path = trim($path, '/');
        if ($path === '') {
            return '/';
        }
        return '/' . $path . (str_contains((string) strrchr('/' . $path, '/'), '.') ? '' : '/');
    }
}
