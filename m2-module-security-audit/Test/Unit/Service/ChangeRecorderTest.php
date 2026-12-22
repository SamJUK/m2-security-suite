<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Test\Unit\Service;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\Setup\Patch\PatchHistory;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityAudit\Model\Config;
use SamJUK\SecurityAudit\Provider\ConfigProvider;
use SamJUK\SecurityAudit\Provider\WidgetInstanceProvider;
use SamJUK\SecurityAudit\Service\ActorResolver;
use SamJUK\SecurityAudit\Service\Auditor;
use SamJUK\SecurityAudit\Service\ChangeRecorder;
use SamJUK\SecurityAudit\Service\ContentScanner;
use SamJUK\SecurityAudit\Service\Registry;
use SamJUK\SecurityAudit\Service\StateHasher;
use SamJUK\SecurityAudit\Test\Unit\Fake\ArrayProvider;
use SamJUK\SecurityAudit\Test\Unit\Fake\InMemoryDriftStore;
use SamJUK\SecurityAudit\Test\Unit\Fake\InMemorySnapshotStore;
use SamJUK\SecurityBase\Model\Config as BaseConfig;
use SamJUK\SecurityBase\Service\SecurityEventService;

class ChangeRecorderTest extends TestCase
{
    private InMemorySnapshotStore $store;
    private ChangeRecorder $recorder;
    private Auditor $auditor;
    private array $providers = [];
    private bool $installed = true;

    protected function setUp(): void
    {
        $base = $this->createMock(BaseConfig::class);
        $base->method('getInstallSecret')->willReturn('fixture');
        $hasher = new StateHasher($base);
        $this->store = new InMemorySnapshotStore($hasher);
        $config = $this->createMock(Config::class);
        $config->method('isAutoAcceptViaMagento')->willReturn(true);
        $config->method('getDefaultSeverity')->willReturn('HIGH');
        foreach (['admin_user', 'acl_role', 'config', 'cron_jobs', 'widget_instance', 'layout_update'] as $type) {
            $this->providers[$type] = new ArrayProvider([], $type);
        }
        $this->auditor = new Auditor(
            new Registry($this->providers),
            $this->store,
            new InMemoryDriftStore($hasher),
            $config,
            $this->createMock(SecurityEventService::class),
            $this->createMock(ActorResolver::class),
            $hasher,
            $this->createMock(ContentScanner::class)
        );
        $paths = $this->createMock(ConfigProvider::class);
        $paths->method('watches')->willReturn(true);
        $widget = $this->createMock(WidgetInstanceProvider::class);
        $widget->method('snapshot')->willReturnCallback(fn ($ids) => $this->providers['widget_instance']->snapshot($ids));
        $patches = $this->createMock(PatchHistory::class);
        $patches->method('isApplied')->willReturnCallback(fn () => $this->installed);
        $logger = $this->createMock(LoggerInterface::class);
        $logger->expects(self::never())->method('error');
        $this->recorder = new ChangeRecorder(
            $this->auditor,
            $this->store,
            $paths,
            $widget,
            $this->createMock(ResourceConnection::class),
            $logger,
            $patches
        );
    }

    public function testRoleReassignmentRefreshesBothGroupsWithoutAcceptingUnrelatedChanges(): void
    {
        $this->providers['admin_user']->rows = [7 => ['role_id' => '2']];
        $this->providers['acl_role']->rows = [2 => ['user_ids' => [7]], 3 => ['user_ids' => []], 4 => ['user_ids' => []]];
        $this->auditor->baseline();
        $this->recorder->role(ChangeRecorder::BEFORE, 9, 'U', UserContextInterface::USER_TYPE_ADMIN, 7);
        $this->providers['admin_user']->rows[7]['role_id'] = '3';
        $this->providers['acl_role']->rows = [2 => ['user_ids' => []], 3 => ['user_ids' => [7]], 4 => ['user_ids' => [8]]];
        $this->recorder->role(ChangeRecorder::AFTER, 9, 'U', UserContextInterface::USER_TYPE_ADMIN, 7);
        self::assertSame('3', $this->store->load('admin_user')[7]['snapshot']['role_id']);
        self::assertSame([], $this->store->load('acl_role')[2]['snapshot']['user_ids']);
        self::assertSame(['7'], $this->store->load('acl_role')[3]['snapshot']['user_ids']);
        self::assertSame([], $this->store->load('acl_role')[4]['snapshot']['user_ids']);
        self::assertSame(['4'], array_column($this->auditor->scan(), 'entity_id'));
    }

    public function testOnlyDefaultScopeUpdatesTheJobAndOnlyAfterInstallation(): void
    {
        $path = 'crontab/default/jobs/demo/schedule/cron_expr';
        $key = 'default|0|' . $path;
        $this->providers['config']->rows = [$key => ['value' => 'new'], 'websites|2|' . $path => ['value' => 'local']];
        $this->providers['cron_jobs']->rows = ['default/demo' => ['schedule' => 'new']];
        $this->installed = false;
        $this->recorder->config(ChangeRecorder::AFTER, '', null, $path);
        self::assertSame([], $this->store->load('config'));
        $this->installed = true;
        $this->recorder->config(ChangeRecorder::AFTER, 'websites', 2, $path);
        self::assertCount(1, $this->store->load('config'));
        self::assertSame([], $this->store->load('cron_jobs'));
        $this->recorder->config(ChangeRecorder::AFTER, '', null, $path);
        self::assertSame('new', $this->store->load('config')[$key]['snapshot']['value']);
        self::assertSame('new', $this->store->load('cron_jobs')['default/demo']['snapshot']['schedule']);
    }

    public function testReplacingWidgetLayoutsRemovesRetiredRowsFromAcceptedState(): void
    {
        $widgets = $this->providers['widget_instance'];
        $layouts = $this->providers['layout_update'];
        $widgets->rows = [1 => ['pages' => [['layout_update_ids' => [10]]]]];
        $layouts->rows = [10 => ['name' => 'first']];
        $this->auditor->baseline();
        $this->recorder->widget(ChangeRecorder::BEFORE, 1);
        $widgets->rows = [1 => ['pages' => [['layout_update_ids' => [12, 13]]]]];
        $layouts->rows = [12 => ['name' => 'second'], 13 => ['name' => 'third']];
        $this->recorder->widget(ChangeRecorder::AFTER, 1);
        self::assertSame([12, 13], array_keys($this->store->load('layout_update')));
        self::assertSame([], $this->auditor->scan());
    }
}
