<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Alert;

use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\Filesystem;
use SamJUK\SecurityBase\Model\Config;

/**
 * SIEM export: one JSON object per line, every event, no threshold. Rotation is left to logrotate.
 */
class JsonlExporter
{
    public function __construct(
        private readonly Config $config,
        private readonly Filesystem $filesystem
    ) {
    }

    public function isEnabled(): bool
    {
        return $this->config->isJsonlEnabled();
    }

    public function getPath(): string
    {
        return $this->filesystem->getDirectoryRead(DirectoryList::LOG)->getAbsolutePath($this->config->getJsonlFile());
    }

    public function write(array $event): void
    {
        $line = json_encode(
            ['ts' => gmdate('c', strtotime((string) $event['created_at'] . ' UTC') ?: time())] + $event,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE
        );

        $stream = $this->filesystem->getDirectoryWrite(DirectoryList::LOG)->openFile($this->config->getJsonlFile(), 'a');
        try {
            $stream->lock();
            $stream->write($line . "\n");
            $stream->unlock();
        } finally {
            $stream->close();
        }
    }
}
