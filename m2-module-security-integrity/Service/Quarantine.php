<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

use Magento\Framework\App\Filesystem\DirectoryList;

/**
 * Moves a file to var/security_quarantine/<sha1>.bin. The original name and extension never
 * survive the move, so nothing in the quarantine can be executed or served by name. Where it
 * came from is kept in <sha1>.json next to it.
 */
class Quarantine
{
    public const DIR = 'security_quarantine';

    public function __construct(
        private readonly DirectoryList $directoryList
    ) {
    }

    /**
     * @return string the quarantined copy, relative to the Magento root
     * @throws \RuntimeException when the file is still in place afterwards
     */
    public function move(string $relativePath, array $meta = []): string
    {
        $root = rtrim($this->directoryList->getRoot(), '/') . '/';
        $source = $root . $relativePath;
        if (is_link($source) || !is_file($source) || !is_readable($source)) {
            throw new \RuntimeException('not a readable regular file');
        }

        $dir = rtrim($this->directoryList->getPath(DirectoryList::VAR_DIR), '/') . '/' . self::DIR;
        if (!is_dir($dir) && !@mkdir($dir, 0750, true) && !is_dir($dir)) {
            throw new \RuntimeException('cannot create ' . $dir);
        }

        $sha1 = (string) sha1_file($source);
        $target = $dir . '/' . $sha1 . '.bin';
        if (!is_file($target) && !@rename($source, $target)) {
            if (!@copy($source, $target)) {
                throw new \RuntimeException('cannot move to ' . $target);
            }
        }
        @chmod($target, 0600);
        if (file_exists($source) && !@unlink($source)) {
            throw new \RuntimeException('copied to ' . $target . ' but cannot delete the original');
        }

        $manifestFile = $dir . '/' . $sha1 . '.json';
        $manifest = is_file($manifestFile) ? (json_decode((string) file_get_contents($manifestFile), true) ?: []) : [];
        $manifest['sha1'] = $sha1;
        $manifest['origins'][] = ['path' => $relativePath, 'quarantined_at' => gmdate('c')] + $meta;
        file_put_contents($manifestFile, json_encode($manifest, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        @chmod($manifestFile, 0600);

        return substr($target, strlen($root));
    }
}
