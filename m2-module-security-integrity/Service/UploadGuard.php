<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Service;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\Filesystem\DirectoryList;
use Magento\Framework\App\State;
use Magento\Framework\Exception\LocalizedException;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityIntegrity\Model\Config;

class UploadGuard
{
    public const EVENT_FLAGGED = 'integrity.upload.flagged';
    public const EVENT_REJECTED = 'integrity.upload.rejected';

    public const STAGE_PRE_WRITE = 'pre_write';
    public const STAGE_POST_WRITE = 'post_write';

    private const MAX_ARCHIVE_ENTRIES = 10000;
    private const USER_TYPES = [1 => 'integration', 2 => 'admin', 3 => 'customer', 4 => 'guest'];

    /** @var array<string, string> temporary path => client file name */
    private array $names = [];

    public function __construct(
        private readonly Config $config,
        private readonly UploadInspector $inspector,
        private readonly EventLogger $events,
        private readonly State $appState,
        private readonly UserContextInterface $userContext,
        private readonly DirectoryList $directoryList
    ) {
    }

    public function isEnabled(): bool
    {
        return $this->config->getUploadMode() !== Config::MODE_OFF;
    }

    /**
     * Framework\Api\Uploader (REST image content) is handed name and temporary path together.
     */
    public function rememberName(string $tmpPath, string $name): void
    {
        $this->names[$tmpPath] = $name;
    }

    /**
     * The client's file name for a temporary path: remembered from the REST uploader, or the
     * matching $_FILES entry of a multipart upload.
     */
    public function nameFor(string $tmpPath): ?string
    {
        if (isset($this->names[$tmpPath])) {
            return $this->names[$tmpPath];
        }
        $found = null;
        $walk = function (mixed $names, mixed $tmpNames) use (&$walk, &$found, $tmpPath): void {
            if (is_array($names) && is_array($tmpNames)) {
                foreach ($names as $key => $name) {
                    $walk($name, $tmpNames[$key] ?? null);
                }
            } elseif (is_string($names) && $tmpNames === $tmpPath) {
                $found = $names;
            }
        };
        // Read-only: the raw name/tmp_name pairs, which Laminas's getFiles() regroups per file.
        // phpcs:ignore Magento2.Security.Superglobal
        foreach ($_FILES as $file) {
            $walk($file['name'] ?? null, $file['tmp_name'] ?? null);
        }
        return $found;
    }

    /**
     * Runs as an Uploader validate callback, before the temporary file is moved into place.
     *
     * @return bool whether the upload was flagged
     * @throws LocalizedException in block mode
     */
    public function checkTemporary(string $tmpPath, string $extension, ?string $name, string $destination): bool
    {
        if (!$this->isEnabled()) {
            return false;
        }
        $blocked = $this->config->getBlockedExtensions();
        $name ??= $this->nameFor($tmpPath);
        unset($this->names[$tmpPath]);
        $reasons = $name !== null
            ? $this->inspector->inspectName($name, $blocked)
            : (in_array(strtolower($extension), $blocked, true) ? [UploadInspector::REASON_BLOCKED_EXTENSION] : []);

        $head = $this->readHead($tmpPath);
        $detected = UploadInspector::sniff($head);
        $entries = $detected === 'zip' || strtolower($extension) === 'zip' ? $this->archiveEntries($tmpPath) : [];
        $reasons = array_values(array_unique(array_merge($reasons, $this->inspector->inspectContent($extension, $head, $entries))));
        if (!$reasons) {
            return false;
        }

        $block = $this->config->getUploadMode() === Config::MODE_BLOCK;
        $this->report($reasons, $name ?? '*.' . $extension, $extension, $detected, @filesize($tmpPath) ?: null, $destination, self::STAGE_PRE_WRITE, $block);
        if ($block) {
            throw new LocalizedException(__('File type not allowed'));
        }
        return true;
    }

    /**
     * Runs after the move, for what only the final name shows: `shell.php.png`.
     *
     * @throws LocalizedException in block mode, after deleting the stored file
     */
    public function checkStored(string $storedPath, string $originalName): void
    {
        if (!$this->isEnabled()) {
            return;
        }
        $blocked = $this->config->getBlockedExtensions();
        $reasons = array_values(array_unique(array_merge(
            $this->inspector->inspectName(basename($storedPath), $blocked),
            $originalName !== '' ? $this->inspector->inspectName($originalName, $blocked) : []
        )));
        if (!$reasons) {
            return;
        }

        $block = $this->config->getUploadMode() === Config::MODE_BLOCK;
        $detected = is_file($storedPath) ? UploadInspector::sniff($this->readHead($storedPath)) : null;
        $size = is_file($storedPath) ? (@filesize($storedPath) ?: null) : null;
        $deleted = null;
        if ($block) {
            $deleted = @unlink($storedPath) || !file_exists($storedPath);
        }
        $this->report(
            $reasons,
            $originalName !== '' ? $originalName : basename($storedPath),
            strtolower(pathinfo($storedPath, PATHINFO_EXTENSION)),
            $detected,
            $size,
            $storedPath,
            self::STAGE_POST_WRITE,
            $block,
            $deleted
        );
        if ($block) {
            throw new LocalizedException(__('File type not allowed'));
        }
    }

    private function report(
        array $reasons,
        string $filename,
        string $extension,
        ?string $detected,
        ?int $size,
        string $destination,
        string $stage,
        bool $blocked,
        ?bool $deleted = null
    ): void {
        try {
            $area = $this->appState->getAreaCode();
        } catch (\Throwable) {
            $area = null;
        }
        try {
            $userType = self::USER_TYPES[(int) $this->userContext->getUserType()] ?? null;
            $userId = $this->userContext->getUserId();
        } catch (\Throwable) {
            $userType = $userId = null;
        }

        $root = rtrim($this->directoryList->getRoot(), '/') . '/';
        $destination = str_starts_with($destination, $root) ? substr($destination, strlen($root)) : $destination;
        $this->events->log(
            Severity::HIGH,
            $blocked ? self::EVENT_REJECTED : self::EVENT_FLAGGED,
            sprintf(
                'Upload %s %s: %s (detected %s, %s, %s)',
                $blocked ? 'rejected' : 'flagged',
                ExecutableDetector::printable(mb_strcut($filename, 0, 120)),
                implode(', ', $reasons),
                $detected ?? '?',
                $stage,
                $area ?? 'no area'
            ),
            'upload',
            null,
            [
                'filename' => ExecutableDetector::printable($filename),
                'extension' => $extension,
                'detected_type' => $detected,
                'reasons' => $reasons,
                'size' => $size,
                'destination' => $destination,
                'stage' => $stage,
                'action' => $blocked ? 'blocked' : 'logged',
                'stored_file_deleted' => $deleted,
                'area' => $area,
                'user_type' => $userType,
                'user_id' => $userId,
            ]
        );
    }

    private function readHead(string $path): string
    {
        $handle = @fopen($path, 'rb');
        if ($handle === false) {
            return '';
        }
        $head = fread($handle, UploadInspector::READ_BYTES);
        fclose($handle);
        return $head === false ? '' : $head;
    }

    /** @return string[] */
    private function archiveEntries(string $path): array
    {
        if (!class_exists(\ZipArchive::class)) {
            return [];
        }
        $zip = new \ZipArchive();
        if ($zip->open($path, \ZipArchive::RDONLY) !== true) {
            return [];
        }
        $entries = [];
        for ($i = 0, $count = min($zip->numFiles, self::MAX_ARCHIVE_ENTRIES); $i < $count; $i++) {
            $name = $zip->getNameIndex($i);
            if ($name !== false) {
                $entries[] = $name;
            }
        }
        $zip->close();
        return $entries;
    }
}
