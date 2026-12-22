<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Service;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Setup\Patch\PatchHistory;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityAudit\Provider\AclRoleProvider;
use SamJUK\SecurityAudit\Provider\AdminUserProvider;
use SamJUK\SecurityAudit\Provider\ConfigProvider;
use SamJUK\SecurityAudit\Provider\CronJobsProvider;
use SamJUK\SecurityAudit\Provider\IntegrationProvider;
use SamJUK\SecurityAudit\Provider\OauthTokenProvider;
use SamJUK\SecurityAudit\Provider\LayoutUpdateProvider;
use SamJUK\SecurityAudit\Provider\TfaUserConfigProvider;
use SamJUK\SecurityAudit\Provider\WidgetInstanceProvider;
use SamJUK\SecurityAudit\Setup\Patch\Data\EstablishBaseline;
use SamJUK\SecurityBase\Service\SelfWatch\ConfigChangeRecorder;

/**
 * Entry point for every save hook. BEFORE checks the row still matches the snapshot, so an SQL
 * change is reported before an ordinary save folds it in (an rp_token set by SQL, then used
 * through the reset form). AFTER records the new state as written by Magento.
 * Never throws: a failed audit must not fail the save.
 */
class ChangeRecorder
{
    public const BEFORE = 'before';
    public const AFTER = 'after';

    /** @var array<int, string[]> widget instance id => layout update ids seen before the save */
    private array $widgetLayoutIds = [];

    public function __construct(
        private readonly Auditor $auditor,
        private readonly SnapshotStore $snapshots,
        private readonly ConfigProvider $configProvider,
        private readonly WidgetInstanceProvider $widgetProvider,
        private readonly ResourceConnection $resource,
        private readonly LoggerInterface $logger,
        private readonly PatchHistory $patches
    ) {
    }

    public function adminUser(string $phase, int $userId, bool $deleted = false): void
    {
        $this->guard(function () use ($phase, $userId, $deleted) {
            if ($phase === self::BEFORE) {
                $this->auditor->scan(AdminUserProvider::TYPE, [$userId]);
                return;
            }
            $oldRoles = $this->storedRoleIds($userId);
            $state = $this->auditor->capture(AdminUserProvider::TYPE, [$userId]);
            $newRoles = self::split($state[(string) $userId]['role_id'] ?? null);
            $this->auditor->capture(AclRoleProvider::TYPE, array_merge($oldRoles, $newRoles));
            if ($deleted) {
                $this->auditor->capture(TfaUserConfigProvider::TYPE, [$userId]);
                $this->auditor->acceptRemovals(OauthTokenProvider::TYPE);
            }
        });
    }

    /**
     * lock(), unlock() and updateFailure() write lock_expires by direct SQL.
     */
    public function adminUserLockState(array $userIds): void
    {
        $this->guard(fn () => $this->auditor->capture(AdminUserProvider::TYPE, $userIds));
    }

    /**
     * @param string|null $roleType G for a group, U for a user or integration assignment
     */
    public function role(string $phase, int $roleId, ?string $roleType, ?int $userType, ?int $userId): void
    {
        $this->guard(function () use ($phase, $roleId, $roleType, $userType, $userId) {
            if ($roleType === 'U' && $userId) {
                if ($userType === UserContextInterface::USER_TYPE_INTEGRATION) {
                    $this->apply($phase, IntegrationProvider::TYPE, [$userId]);
                } elseif ($userType === UserContextInterface::USER_TYPE_ADMIN) {
                    $this->adminUser($phase, $userId);
                }
                return;
            }
            if ($phase === self::BEFORE) {
                $this->auditor->scan(AclRoleProvider::TYPE, [$roleId]);
                return;
            }
            $oldUsers = $this->snapshots->load(AclRoleProvider::TYPE, [(string) $roleId])[(string) $roleId]['snapshot']['user_ids'] ?? [];
            $state = $this->auditor->capture(AclRoleProvider::TYPE, [$roleId]);
            $newUsers = $state[(string) $roleId]['user_ids'] ?? [];
            $this->auditor->capture(AdminUserProvider::TYPE, array_merge($oldUsers, $newUsers));
        });
    }

    /**
     * Rules::saveRel() rewrites authorization_rule by direct delete and insert.
     */
    public function rules(string $phase, int $roleId): void
    {
        $this->guard(function () use ($phase, $roleId) {
            $connection = $this->resource->getConnection();
            $role = $connection->fetchRow(
                $connection->select()
                    ->from($this->resource->getTableName('authorization_role'), ['role_type', 'user_type', 'user_id'])
                    ->where('role_id = ?', $roleId)
            );
            if (!$role) {
                return;
            }
            if ($role['role_type'] === 'G') {
                $this->apply($phase, AclRoleProvider::TYPE, [$roleId]);
            } elseif ((int) $role['user_type'] === UserContextInterface::USER_TYPE_INTEGRATION) {
                $this->apply($phase, IntegrationProvider::TYPE, [(int) $role['user_id']]);
            }
        });
    }

    public function integration(string $phase, int $integrationId): void
    {
        $this->guard(fn () => $this->apply($phase, IntegrationProvider::TYPE, [$integrationId]));
    }

    public function consumer(string $phase, int $consumerId, bool $deleted = false): void
    {
        $this->guard(function () use ($phase, $consumerId, $deleted) {
            $this->apply($phase, IntegrationProvider::TYPE, $this->integrationsForConsumer($consumerId));
            if ($deleted && $phase === self::AFTER) {
                $this->auditor->acceptRemovals(OauthTokenProvider::TYPE);
            }
        });
    }

    public function token(string $phase, int $tokenId, ?int $consumerId): void
    {
        $this->guard(function () use ($phase, $tokenId, $consumerId) {
            $this->apply($phase, OauthTokenProvider::TYPE, [$tokenId]);
            if ($consumerId) {
                $this->apply($phase, IntegrationProvider::TYPE, $this->integrationsForConsumer($consumerId));
            }
        });
    }

    public function tokensPurged(): void
    {
        $this->guard(fn () => $this->auditor->acceptRemovals(OauthTokenProvider::TYPE));
    }

    public function config(string $phase, string $scope, int|string|null $scopeId, string $path): void
    {
        $this->guard(function () use ($phase, $scope, $scopeId, $path) {
            if (!$this->configProvider->watches($path)) {
                return;
            }
            $id = ConfigProvider::entityId($scope ?: 'default', (int) $scopeId, $path);
            // Base already emits suite.config.changed for its own paths; still snapshot them.
            $this->apply($phase, ConfigProvider::TYPE, [$id], !ConfigChangeRecorder::isSuitePath($path));
            $cronJob = ($scope ?: 'default') === 'default' ? CronJobsProvider::entityIdForPath($path) : null;
            if ($cronJob !== null) {
                $this->apply($phase, CronJobsProvider::TYPE, [$cronJob]);
            }
        });
    }

    /**
     * CMS block, CMS page, email template and layout update saves and deletes.
     */
    public function entity(string $phase, string $type, int $id): void
    {
        $this->guard(fn () => $this->apply($phase, $type, [$id]));
    }

    /**
     * The widget resource deletes and re-inserts the instance's layout_update rows by direct SQL
     * on every save, so those are captured with it (without their own changed events).
     */
    public function widget(string $phase, int $instanceId): void
    {
        $this->guard(function () use ($phase, $instanceId) {
            if ($phase === self::BEFORE) {
                $this->auditor->scan(WidgetInstanceProvider::TYPE, [$instanceId]);
                $current = iterator_to_array($this->widgetProvider->snapshot([(string) $instanceId]));
                $this->widgetLayoutIds[$instanceId] = WidgetInstanceProvider::layoutUpdateIds($current[(string) $instanceId] ?? null);
                $this->apply($phase, LayoutUpdateProvider::TYPE, $this->widgetLayoutIds[$instanceId]);
                return;
            }
            $old = WidgetInstanceProvider::layoutUpdateIds(
                $this->snapshots->load(WidgetInstanceProvider::TYPE, [(string) $instanceId])[(string) $instanceId]['snapshot'] ?? null
            );
            $state = $this->auditor->capture(WidgetInstanceProvider::TYPE, [$instanceId]);
            $new = WidgetInstanceProvider::layoutUpdateIds($state[(string) $instanceId] ?? null);
            $before = $this->widgetLayoutIds[$instanceId] ?? [];
            unset($this->widgetLayoutIds[$instanceId]);
            $this->auditor->capture(LayoutUpdateProvider::TYPE, array_merge($old, $before, $new), null, false);
        });
    }

    public function tfa(string $phase, int $userId): void
    {
        $this->guard(fn () => $this->apply($phase, TfaUserConfigProvider::TYPE, [$userId]));
    }

    private function apply(string $phase, string $type, array $ids, bool $emit = true): void
    {
        $ids = array_filter($ids);
        if (!$ids) {
            return;
        }
        $phase === self::BEFORE
            ? $this->auditor->scan($type, $ids)
            : $this->auditor->capture($type, $ids, null, $emit);
    }

    private function storedRoleIds(int $userId): array
    {
        $stored = $this->snapshots->load(AdminUserProvider::TYPE, [(string) $userId]);
        return self::split($stored[(string) $userId]['snapshot']['role_id'] ?? null);
    }

    private function integrationsForConsumer(int $consumerId): array
    {
        $connection = $this->resource->getConnection();
        return $connection->fetchCol(
            $connection->select()
                ->from($this->resource->getTableName('integration'), ['integration_id'])
                ->where('consumer_id = ?', $consumerId)
        );
    }

    private static function split(?string $ids): array
    {
        return $ids === null || $ids === '' ? [] : explode(',', $ids);
    }

    private function guard(callable $callback): void
    {
        try {
            // Magento saves default entities during setup, before there is a snapshot to compare.
            if ($this->patches->isApplied(EstablishBaseline::class)) {
                $callback();
            }
        } catch (\Throwable $e) {
            $this->logger->error('[SecurityAudit] Could not record change: ' . $e->getMessage(), ['exception' => $e]);
        }
    }
}
