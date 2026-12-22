<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

use Magento\Framework\App\Filesystem\DirectoryList;

class ManifestBuilder
{
    public function __construct(
        private readonly DirectoryList $directoryList,
        private readonly FileWalker $walker,
        private readonly FileHasher $hasher
    ) {
    }

    /**
     * @param string[] $includes globs
     * @param string[] $excludes globs
     * @return array<string, array{hash: string, size: int, mode: string}> path => entry
     */
    public function collect(array $includes, array $excludes = []): array
    {
        $root = rtrim($this->directoryList->getRoot(), '/') . '/';
        $this->walker->reset();

        $paths = [];
        $walkGlobs = [];
        foreach ($includes as $glob) {
            $glob = ltrim($glob, '/');
            $wildcard = PathMatcher::hasWildcard($glob);
            $prefix = $wildcard ? PathMatcher::staticPrefix($glob) : dirname($glob);
            if (!$this->canTraverse($root, $prefix, $wildcard)) {
                continue;
            }
            if (!$wildcard) {
                if (is_file($root . $glob) || is_link($root . $glob)) {
                    $paths[$glob] = true;
                }
                continue;
            }
            if (!str_contains($glob, '**')) {
                foreach ($this->expand($root, $glob) as $match) {
                    if (is_file($match) || is_link($match)) {
                        $paths[substr($match, strlen($root))] = true;
                    }
                }
                continue;
            }
            $walkGlobs[$prefix][] = $glob;
        }

        foreach ($this->outermost(array_keys($walkGlobs)) as $dir => $globs) {
            $globs = array_merge(...array_map(fn ($prefix) => $walkGlobs[$prefix], $globs));
            foreach ($this->walker->walk($root, $dir, $excludes) as $path => $entry) {
                if (PathMatcher::matchesAny($path, $globs)) {
                    $paths[$path] = true;
                }
            }
        }

        $manifest = [];
        foreach (array_keys($paths) as $path) {
            $path = (string) $path;
            if ($excludes && PathMatcher::matchesAny($path, $excludes)) {
                continue;
            }
            $absolute = $root . $path;
            $hash = $this->hasher->hashFile($absolute);
            if ($hash === null) {
                $this->walker->addUnreadable($path);
                $hash = 'unreadable';
            }
            $stat = is_link($absolute) ? @lstat($absolute) : @stat($absolute);
            $manifest[$path] = [
                'hash' => $hash,
                'size' => $stat === false ? 0 : (int) $stat['size'],
                'mode' => $stat === false ? '' : substr(sprintf('%o', $stat['mode']), -4),
            ];
        }
        ksort($manifest, SORT_STRING);
        return $manifest;
    }

    private function expand(string $root, string $pattern): \Generator
    {
        $parent = dirname($pattern);
        if (PathMatcher::hasWildcard($parent)) {
            foreach ($this->expand($root, $parent) as $directory) {
                $prefix = substr($directory, strlen($root));
                if ($this->canTraverse($root, $prefix, true)) {
                    yield from $this->matches($directory . '/' . basename($pattern), $prefix);
                }
            }
            return;
        }
        yield from $this->matches($root . $pattern, $parent === '.' ? '' : $parent);
    }

    private function matches(string $pattern, string $prefix): \Generator
    {
        $matches = glob($pattern, GLOB_NOSORT | GLOB_ERR);
        if ($matches === false) {
            $this->walker->addUnreadable($prefix);
            return;
        }
        yield from $matches;
    }

    private function canTraverse(string $root, string $prefix, bool $enumerate): bool
    {
        $path = '';
        foreach (explode('/', $prefix) as $part) {
            $path = ltrim($path . '/' . $part, '/');
            if (!is_dir($root . $path)) {
                return false;
            }
            if (!is_executable($root . $path) || ($enumerate && $path === $prefix && !is_readable($root . $path))) {
                $this->walker->addUnreadable($path);
                return false;
            }
        }
        return true;
    }

    /** @return string[] */
    public function getUnreadable(): array
    {
        return $this->walker->getUnreadable();
    }

    /**
     * Walk each directory once: a prefix inside another prefix rides along with it.
     *
     * @param string[] $prefixes
     * @return array<string, string[]> directory to walk => prefixes it covers
     */
    private function outermost(array $prefixes): array
    {
        sort($prefixes, SORT_STRING);
        $walks = [];
        foreach ($prefixes as $prefix) {
            foreach (array_keys($walks) as $dir) {
                if ($dir === '' || $prefix === $dir || str_starts_with($prefix, $dir . '/')) {
                    $walks[$dir][] = $prefix;
                    continue 2;
                }
            }
            $walks[$prefix] = [$prefix];
        }
        return $walks;
    }
}
