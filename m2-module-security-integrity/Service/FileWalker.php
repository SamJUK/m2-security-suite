<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

/**
 * Never follows a symlink (a link is reported as an entry of its own), skips directories it
 * cannot open instead of aborting, and stops at the deadline.
 */
class FileWalker
{
    private const DEADLINE_CHECK_EVERY = 250;

    /** @var string[] */
    private array $unreadable = [];
    private bool $timedOut = false;

    public function reset(): void
    {
        $this->unreadable = [];
        $this->timedOut = false;
    }

    /**
     * @param string[] $excluded globs relative to $rootDir
     * @return \Generator<string, \SplFileInfo> relative path => entry
     */
    public function walk(string $rootDir, string $relative, array $excluded = [], ?float $deadline = null): \Generator
    {
        $base = rtrim($rootDir, '/') . '/';
        $start = $base . trim($relative, '/');
        if (is_link($start) || !is_dir($start)) {
            return;
        }
        if (!is_readable($start) || !is_executable($start)) {
            $this->unreadable[] = $relative;
            return;
        }

        $offset = strlen($base);
        $filter = new \RecursiveCallbackFilterIterator(
            new \RecursiveDirectoryIterator($start, \FilesystemIterator::SKIP_DOTS),
            function (\SplFileInfo $entry) use ($offset, $excluded): bool {
                $path = substr($entry->getPathname(), $offset);
                if ($excluded && PathMatcher::matchesAny($path, $excluded)) {
                    return false;
                }
                if (!$entry->isLink() && $entry->isDir() && !($entry->isReadable() && $entry->isExecutable())) {
                    $this->unreadable[] = $path;
                    return false;
                }
                return true;
            }
        );
        $iterator = new \RecursiveIteratorIterator(
            $filter,
            \RecursiveIteratorIterator::LEAVES_ONLY,
            \RecursiveIteratorIterator::CATCH_GET_CHILD
        );

        $count = 0;
        foreach ($iterator as $entry) {
            if ($deadline !== null && ++$count % self::DEADLINE_CHECK_EVERY === 0 && microtime(true) > $deadline) {
                $this->timedOut = true;
                return;
            }
            if (!$entry->isLink() && $entry->isDir()) {
                continue;
            }
            yield substr($entry->getPathname(), $offset) => $entry;
        }
    }

    /** @return string[] */
    public function getUnreadable(): array
    {
        return $this->unreadable;
    }

    public function addUnreadable(string $path): void
    {
        $this->unreadable[] = $path;
    }

    public function hasTimedOut(): bool
    {
        return $this->timedOut;
    }
}
