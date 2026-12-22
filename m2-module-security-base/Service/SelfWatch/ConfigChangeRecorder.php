<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\SelfWatch;

use Magento\Backend\Model\Auth\Session as AuthSession;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\WebhookUrl;
use SamJUK\SecurityBase\Service\ClientIp;
use SamJUK\SecurityBase\Service\SecurityEventService;

/**
 * Emits suite.config.changed for any write to a samjuk_security* path: admin saves and
 * bin/magento config:set (both go through Magento\Config\Model\Config::save) and direct
 * WriterInterface/saveConfig writes. Old values are collected per request as each field saves.
 */
class ConfigChangeRecorder
{
    public const PREFIX = 'samjuk_security';
    public const EVENT = 'suite.config.changed';
    private const ENCRYPTED_PATHS = [
        ...WebhookUrl::PATHS,
        Config::XML_PATH_INSTALL_SECRET,
        Config::XML_PATH_WEBHOOK_SECRET,
    ];
    private const MASK = '[redacted]';
    private const SENSITIVE = '/secret|password|token|api_?key|webhook_url/i';

    /** @var array<string, array{old: mixed, new: mixed}> */
    private array $pending = [];

    public function __construct(
        private readonly SecurityEventService $eventService,
        private readonly AuthSession $authSession,
        private readonly ClientIp $clientIp,
        private readonly LoggerInterface $logger
    ) {
    }

    public static function isSuitePath(string $path): bool
    {
        return str_starts_with($path, self::PREFIX);
    }

    public function collect(string $path, mixed $old, mixed $new, bool $sensitive): void
    {
        $this->pending[$path] = [
            'old' => $this->mask($path, $old, $sensitive),
            'new' => $this->mask($path, $new, $sensitive),
        ];
    }

    /**
     * @param string[] $changedPaths
     */
    public function recordSection(string $section, array $changedPaths): void
    {
        $changes = [];
        foreach ($changedPaths as $path) {
            // Magento lists masked fields as changed even when the encrypted backend skips the save.
            if (in_array($path, self::ENCRYPTED_PATHS, true) && !isset($this->pending[$path])) {
                continue;
            }
            $changes[$path] = $this->pending[$path] ?? ['old' => null, 'new' => null];
        }
        foreach ($this->pending as $path => $change) {
            if (str_starts_with($path, $section . '/')) {
                $changes[$path] ??= $change;
                unset($this->pending[$path]);
            }
        }

        if ($changes) {
            $this->emit($section, $changes, 'config save');
        }
    }

    public function recordDirectWrite(string $path, mixed $new, bool $deleted): void
    {
        $this->emit(
            strtok($path, '/') ?: self::PREFIX,
            [$path => ['old' => null, 'new' => $deleted ? '[deleted]' : $this->mask($path, $new, false)]],
            'direct write'
        );
    }

    private function emit(string $section, array $changes, string $via): void
    {
        try {
            $actor = $this->actor();
            $ip = $this->clientIp->get();
            $this->eventService->high(
                self::EVENT,
                'base',
                sprintf(
                    'Security suite configuration changed by %s%s: %s',
                    $actor,
                    $ip !== ClientIp::UNKNOWN ? ' from ' . $ip : '',
                    implode(', ', array_keys($changes))
                ),
                'config_section',
                $section,
                ['changes' => $changes, 'actor' => $actor, 'via' => $via, 'sapi' => PHP_SAPI]
            );
        } catch (\Throwable $e) {
            $this->logger->error('[SecurityBase] Could not record config change: ' . $e->getMessage());
        }
    }

    private function actor(): string
    {
        if (PHP_SAPI === 'cli') {
            $user = function_exists('posix_geteuid') ? (posix_getpwuid(posix_geteuid())['name'] ?? null) : null;
            return 'cli:' . ($user ?: get_current_user() ?: 'unknown');
        }

        try {
            $user = $this->authSession->getUser();
            return $user ? 'admin:' . $user->getUserName() : 'unknown';
        } catch (\Throwable) {
            return 'unknown';
        }
    }

    private function mask(string $path, mixed $value, bool $sensitive): mixed
    {
        if ($value === null || $value === '') {
            return $value;
        }
        if ($sensitive || preg_match(self::SENSITIVE, $path)) {
            return self::MASK;
        }
        return is_scalar($value) ? mb_substr((string) $value, 0, 500) : $value;
    }
}
