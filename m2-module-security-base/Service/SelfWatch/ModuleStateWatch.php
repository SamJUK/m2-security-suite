<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\SelfWatch;

use Magento\Framework\App\DeploymentConfig\Reader;
use Magento\Framework\Config\File\ConfigFilePool;
use Magento\Framework\FlagManager;
use SamJUK\SecurityBase\Service\SecurityEventService;

/**
 * Compares app/etc/config.php against the last snapshot. Disabling (or removing) a watched
 * module raises CRITICAL suite.module.disabled. The first run only records the snapshot.
 */
class ModuleStateWatch
{
    public const FLAG = 'samjuk_security_module_state';
    private const WATCHED = '/^(SamJUK_Security.*|Magento_TwoFactorAuth|Magento_Csp|Magento_ReCaptcha.*)$/';

    public function __construct(
        private readonly Reader $reader,
        private readonly FlagManager $flagManager,
        private readonly SecurityEventService $eventService
    ) {
    }

    /**
     * @return array<string, int>
     */
    public function current(): array
    {
        $modules = (array) ($this->reader->load(ConfigFilePool::APP_CONFIG)['modules'] ?? []);
        $watched = array_filter($modules, fn ($name) => preg_match(self::WATCHED, (string) $name), ARRAY_FILTER_USE_KEY);
        ksort($watched);
        return array_map('intval', $watched);
    }

    /**
     * @return array<string, int>|null
     */
    public function snapshot(): ?array
    {
        $snapshot = $this->flagManager->getFlagData(self::FLAG);
        return is_array($snapshot) ? $snapshot : null;
    }

    /**
     * @return array{disabled: string[], enabled: string[]}
     */
    public function check(): array
    {
        $current = $this->current();
        $previous = $this->snapshot();
        $changes = ['disabled' => [], 'enabled' => []];

        if ($previous !== null) {
            foreach ($previous as $module => $state) {
                if ($state === 1 && ($current[$module] ?? 0) === 0) {
                    $changes['disabled'][] = $module;
                }
            }
            foreach ($current as $module => $state) {
                if ($state === 1 && ($previous[$module] ?? 0) === 0) {
                    $changes['enabled'][] = $module;
                }
            }
        }

        if ($changes['disabled']) {
            $this->eventService->critical(
                'suite.module.disabled',
                'base',
                'Security module(s) disabled or removed: ' . implode(', ', $changes['disabled']),
                'module',
                implode(',', $changes['disabled']),
                ['disabled' => $changes['disabled'], 'removed' => array_values(array_diff($changes['disabled'], array_keys($current)))]
            );
        }
        if ($changes['enabled']) {
            $this->eventService->info(
                'suite.module.enabled',
                'base',
                'Security module(s) enabled: ' . implode(', ', $changes['enabled']),
                'module',
                implode(',', $changes['enabled']),
                ['enabled' => $changes['enabled']]
            );
        }

        $this->flagManager->saveFlag(self::FLAG, $current);
        return $changes;
    }
}
