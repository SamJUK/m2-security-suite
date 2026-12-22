<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Model;

use Magento\Framework\App\Config\ScopeConfigInterface;

class Config
{
    public const MODE_OFF = 'off';
    public const MODE_LOG = 'log';
    public const MODE_QUARANTINE = 'quarantine';
    public const MODE_BLOCK = 'block';

    private const TRIPWIRE = 'samjuk_security_integrity/tripwire/';
    private const MANIFEST = 'samjuk_security_integrity/manifest/';
    private const UPLOAD = 'samjuk_security_integrity/upload/';

    private const VENDOR_FULL_GLOB = 'vendor/**/*.php';

    public function __construct(
        private readonly ScopeConfigInterface $scopeConfig
    ) {
    }

    public function getTripwireMode(): string
    {
        $mode = strtolower(trim((string) $this->scalar(self::TRIPWIRE . 'mode')));
        return in_array($mode, [self::MODE_OFF, self::MODE_LOG, self::MODE_QUARANTINE], true) ? $mode : self::MODE_LOG;
    }

    /** @return string[] */
    public function getTripwireRoots(): array
    {
        return array_map(fn (string $path) => trim($path, '/'), $this->lines(self::TRIPWIRE . 'roots'));
    }

    /** @return string[] roots where every file not in the allowed list is reported */
    public function getStrictRoots(): array
    {
        return array_map(fn (string $path) => trim($path, '/'), $this->lines(self::TRIPWIRE . 'strict_roots'));
    }

    /** @return string[] */
    public function getExcluded(): array
    {
        return $this->lines(self::TRIPWIRE . 'excluded');
    }

    /** @return string[] globs of files that are expected where they are */
    public function getAllowed(): array
    {
        return $this->lines(self::TRIPWIRE . 'allowed');
    }

    /** @return string[] */
    public function getContentRoots(): array
    {
        return array_map(fn (string $path) => trim($path, '/'), $this->lines(self::TRIPWIRE . 'content_roots'));
    }

    public function getContentMaxBytes(): int
    {
        return max(0, (int) $this->scalar(self::TRIPWIRE . 'content_max_bytes'));
    }

    public function getMaxSeconds(): int
    {
        return max(5, (int) $this->scalar(self::TRIPWIRE . 'max_seconds') ?: 120);
    }

    public function getRealertHours(): int
    {
        return max(1, (int) $this->scalar(self::TRIPWIRE . 'realert_hours') ?: 24);
    }

    /** @return string[] */
    public function getManifestIncludes(): array
    {
        $includes = $this->lines(self::MANIFEST . 'include');
        if ($this->scopeConfig->isSetFlag(self::MANIFEST . 'vendor_full')) {
            $includes[] = self::VENDOR_FULL_GLOB;
        }
        return array_values(array_unique($includes));
    }

    /** @return string[] */
    public function getManifestExcludes(): array
    {
        return $this->lines(self::MANIFEST . 'exclude');
    }

    public function isDeployAutoRebaseline(): bool
    {
        return $this->scopeConfig->isSetFlag(self::MANIFEST . 'deploy_auto_rebaseline');
    }

    public function getUploadMode(): string
    {
        $mode = strtolower(trim($this->scalar(self::UPLOAD . 'mode')));
        return in_array($mode, [self::MODE_OFF, self::MODE_LOG, self::MODE_BLOCK], true) ? $mode : self::MODE_LOG;
    }

    public function isSvgAllowed(): bool
    {
        return $this->scopeConfig->isSetFlag(self::UPLOAD . 'allow_svg');
    }

    /**
     * @return string[] lower case, no dots; svg and svgz dropped when SVG is allowed
     */
    public function getBlockedExtensions(): array
    {
        $extensions = preg_split('/[\s,;|]+/', strtolower($this->scalar(self::UPLOAD . 'blocked_extensions'))) ?: [];
        $extensions = array_filter(array_map(fn (string $ext) => ltrim($ext, '.*'), $extensions));
        if ($this->isSvgAllowed()) {
            $extensions = array_diff($extensions, ['svg', 'svgz']);
        }
        return array_values(array_unique($extensions));
    }

    /**
     * A config node saved at a deeper path turns the value into an array; never let that throw.
     */
    protected function scalar(string $path): string
    {
        $value = $this->scopeConfig->getValue($path);
        if (is_array($value)) {
            $value = implode("\n", array_filter(array_map(
                fn ($item) => is_scalar($item) ? (string) $item : '',
                self::flatten($value)
            )));
        }
        return (string) $value;
    }

    /** @return string[] one entry per line, # comments ignored */
    protected function lines(string $path): array
    {
        $lines = preg_split('/\R/', $this->scalar($path)) ?: [];
        return array_values(array_filter(
            array_map('trim', $lines),
            fn (string $line) => $line !== '' && !str_starts_with($line, '#')
        ));
    }

    private static function flatten(array $value): array
    {
        $flat = [];
        array_walk_recursive($value, function ($item) use (&$flat) {
            $flat[] = $item;
        });
        return $flat;
    }
}
