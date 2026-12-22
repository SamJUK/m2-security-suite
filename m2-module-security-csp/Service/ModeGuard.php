<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Service;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\FlagManager;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityCsp\Model\Config;

/**
 * Report-only mode or inline scripts on checkout is what an injected skimmer needs to run. These
 * paths are not in system.xml, so config:set refuses them and the admin cannot show them: they
 * change through direct SQL, a module saving the config model, or config.php. The observer
 * catches model saves as they happen; the cron reads core_config_data for everything else.
 * Each flip alerts once until it is reverted.
 */
class ModeGuard
{
    public const EVENT = 'csp.mode.weakened';
    public const WATCHED = [
        'csp/mode/storefront_checkout_index_index/report_only',
        'csp/policies/storefront_checkout_index_index/scripts/inline',
        'csp/mode/storefront_hyva_checkout_index_index/report_only',
        'csp/policies/storefront_hyva_checkout_index_index/scripts/inline',
    ];

    private const FLAG = 'samjuk_security_csp_mode_guard';

    public function __construct(
        private readonly Config $config,
        private readonly ResourceConnection $resource,
        private readonly FlagManager $flagManager,
        private readonly SecurityEventService $events
    ) {
    }

    public static function isWatched(string $path): bool
    {
        return in_array($path, self::WATCHED, true);
    }

    public function recordSave(string $path, string $scope, int $scopeId, mixed $old, mixed $new, string $actor): void
    {
        $key = $path . '|' . $scope . '|' . $scopeId;
        $alerted = $this->alerted();
        if ((string) $new !== '1') {
            unset($alerted[$key]);
        } elseif ((string) $old !== '1' && !isset($alerted[$key]) && $this->config->isGuardEnabled()) {
            $this->alert($path, $scope, $scopeId, $actor, $old);
            $alerted[$key] = true;
        }
        $this->flagManager->saveFlag(self::FLAG, $alerted);
    }

    /**
     * @return int alerts raised
     */
    public function check(): int
    {
        if (!$this->config->isGuardEnabled()) {
            return 0;
        }
        $connection = $this->resource->getConnection();
        $rows = $connection->fetchAll(
            $connection->select()
                ->from($this->resource->getTableName('core_config_data'), ['path', 'scope', 'scope_id'])
                ->where('path IN (?)', self::WATCHED)
                ->where('value = ?', '1')
        );

        $previous = $this->alerted();
        $current = [];
        $raised = 0;
        foreach ($rows as $row) {
            $key = $row['path'] . '|' . $row['scope'] . '|' . $row['scope_id'];
            $current[$key] = true;
            if (!isset($previous[$key])) {
                $this->alert($row['path'], $row['scope'], (int) $row['scope_id'], 'found in core_config_data', null);
                $raised++;
            }
        }
        $this->flagManager->saveFlag(self::FLAG, $current);
        return $raised;
    }

    private function alert(string $path, string $scope, int $scopeId, string $actor, mixed $old): void
    {
        $this->events->high(
            self::EVENT,
            Config::MODULE,
            sprintf('Checkout CSP weakened: %s is 1 [%s %d], %s', $path, $scope, $scopeId, $actor),
            'config_path',
            $path,
            ['path' => $path, 'scope' => $scope, 'scope_id' => $scopeId, 'old_value' => $old, 'new_value' => '1', 'actor' => $actor]
        );
    }

    private function alerted(): array
    {
        $data = $this->flagManager->getFlagData(self::FLAG);
        return is_array($data) ? $data : [];
    }
}
