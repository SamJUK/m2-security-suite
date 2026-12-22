<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

use Magento\Cms\Api\BlockRepositoryInterface;
use Magento\Cms\Model\Block;
use Magento\Framework\App\Bootstrap;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\App\State;
use Magento\Framework\Module\Manager;
use Magento\Framework\ObjectManager\ConfigLoaderInterface;
use Magento\Config\Model\Config\Backend\Encrypted;
use Magento\Config\Model\Config\Structure;
use Magento\Config\Model\Config\TypePool;
use Magento\Framework\App\Config\ReinitableConfigInterface;
use Magento\Framework\App\Config\Storage\WriterInterface;
use SamJUK\SecurityBase\Model\Config as BaseConfig;
use SamJUK\SecurityBase\Setup\Patch\Data\EncryptWebhookUrls;
use SamJUK\SecurityAudit\Provider\AclRoleProvider;
use SamJUK\SecurityAudit\Provider\AdminUserProvider;
use SamJUK\SecurityAudit\Provider\ConfigProvider;
use SamJUK\SecurityAudit\Service\ActorResolver;
use SamJUK\SecurityAudit\Service\Auditor;
use SamJUK\SecurityAudit\Service\DriftStore;
use SamJUK\SecurityAudit\Service\SnapshotStore;
use SamJUK\SecurityAudit\Service\StateHasher;
use Magento\Framework\FlagManager;
use SamJUK\SecurityAccount\Model\ResourceModel\Attempt as Login;
use SamJUK\SecurityFraud\Model\ResourceModel\Attempt as Checkout;
use SamJUK\SecurityBase\Service\SelfWatch\Heartbeat;
use SamJUK\SecurityBase\Service\SelfWatch\Operations;
use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;
use SamJUK\SecurityBase\Service\Alert\TestDelivery;
use SamJUK\SecurityBase\Model\BlocklistRepository;
use SamJUK\SecurityBase\Model\ResourceModel\AlertQueue;
use SamJUK\SecurityBase\Service\Alert\ChannelPool;
use SamJUK\SecurityBase\Service\Alert\Dispatcher;
use SamJUK\SecurityCsp\Model\ResourceModel\Script;
use SamJUK\SecurityIntegrity\Service\DriftStore as IntegrityDrifts;
use SamJUK\SecurityIntegrity\Service\DriftAcknowledger;
use SamJUK\SecurityWebapi\Service\IntegrationIpSeen;

if (PHP_SAPI !== 'cli' || $argv !== [$argv[0], '--disposable-store']) {
    exit(1);
}
require getcwd() . '/app/bootstrap.php';

function check(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$objects = Bootstrap::create(BP, $_SERVER)->getObjectManager();
$objects->get(State::class)->setAreaCode('adminhtml');
$objects->configure($objects->get(ConfigLoaderInterface::class)->load('adminhtml'));
$structure = $objects->get(Structure::class);
$modules = $objects->get(Manager::class);
foreach (['Base', 'Audit', 'Integrity', 'Account', 'Csp', 'Fraud', 'Ratelimit', 'Webapi'] as $module) {
    check($modules->isEnabled('SamJUK_Security' . $module), "Missing module $module");
    if ($module !== 'Base') {
        $required = $objects->get(\Magento\Framework\Module\PackageInfo::class)->getRequire('SamJUK_Security' . $module);
        check(in_array('SamJUK_SecurityBase', $required, true), "Missing Magento dependency on Base for $module");
    }
    $section = 'samjuk_security' . ($module === 'Base' ? '' : '_' . strtolower($module));
    check((bool) $structure->getElement($section)->getLabel(), "Missing Admin section $section");
}

foreach ($objects->get(ChannelPool::class)->all() as $channel) {
    check(!$channel->isEnabled(), 'Disable alert channels before testing');
}
$resource = $objects->get(ResourceConnection::class);
$db = $resource->getConnection();
$snapshots = $objects->get(SnapshotStore::class)->load('module_state');
check((bool) $snapshots, 'Install did not establish a module baseline');
$hasher = $objects->get(StateHasher::class);
foreach ($snapshots as $snapshot) {
    check($hasher->hash($snapshot['snapshot']) === $snapshot['snapshot_hash'], 'Install baseline does not verify');
}
$audit = $objects->get(Auditor::class);
$drifts = $objects->get(DriftStore::class);
$db->beginTransaction();
try {
    $operations = $objects->get(Operations::class);
    $initial = $operations->report();
    $version = \Composer\InstalledVersions::getPrettyVersion('samjuk/m2-security-suite');
    if (preg_match('/^v?\d+\.\d+\.\d+(?:-rc\d+)?$/iD', (string) $version)) {
        foreach ($initial['modules'] as $name => $module) {
            check($module['version'] === $version, "Incorrect suite version for $name");
        }
    }
    check($initial['missing_tables'] === 0, 'Incomplete suite schema');
    check(count($initial['modules']) === 8 && $initial['monitoring_enabled'], 'Missing monitoring status');
    check($initial['findings']['Audit']['baseline'] && $initial['findings']['Integrity']['baseline'], 'Missing baseline');
    check($initial['scans']['pages']['status'] === 'off', 'Page scan should require explicit opt-in');
    check(!$objects->get(TestDelivery::class)->send('email'), 'Disabled channel accepted');

    $settings = $objects->create(\Magento\Framework\App\MutableScopeConfig::class);
    $settings->setValue('samjuk_security/alerting/webhook_enabled', '1');
    $settings->setValue('samjuk_security/alerting/webhook_url', 'https://fixture.example.test/saved');
    $config = $objects->create(\SamJUK\SecurityBase\Model\Config::class, ['scopeConfig' => $settings]);
    $transport = new class extends \SamJUK\SecurityBase\Service\Alert\HttpPoster {
        public int $calls = 0;

        public function __construct()
        {
        }

        public function post(string $url, string $body, array $headers = []): int
        {
            check($url === 'https://fixture.example.test/saved', 'Wrong destination');
            check(json_decode($body, true, flags: JSON_THROW_ON_ERROR)['event_type'] === 'alert.test', 'Wrong event');
            ++$this->calls;
            return 204;
        }
    };
    $pool = new ChannelPool([new \SamJUK\SecurityBase\Service\Alert\WebhookAlertHandler($config, $transport)]);
    $delivery = new TestDelivery($pool);
    check(!$delivery->send('unknown') && $delivery->send('webhook') && $transport->calls === 1, 'Test delivery failed');
    $alternate = clone $resource;
    $alternate->setMappedTableName('samjuk_security_alert_queue', 'samjuk_security_missing_fixture');
    $partial = $objects->create(Operations::class, ['resource' => $alternate, 'channels' => $pool])->report();
    check($partial['missing_tables'] === 1, 'Missing alert queue undetected');
    check(($partial['alerts']['webhook']['status'] ?? '') === 'ready'
        && $partial['alerts']['webhook']['pending'] === null, 'Direct delivery incorrectly depends on the queue');
    check(!str_contains(json_encode($partial, JSON_THROW_ON_ERROR), 'fixture.example.test'), 'Diagnostic destination leaked');

    $flags = $objects->get(FlagManager::class);
    $flags->saveFlag(Heartbeat::FLAG, time() - 9000);
    $db->insert($resource->getTableName('cron_schedule'), [
        'job_code' => 'samjuk_security_alert_dispatch', 'status' => 'success', 'finished_at' => gmdate('Y-m-d H:i:s'),
    ]);
    check(!$operations->report()['cron']['current'], 'Old heartbeat reported current');
    $flags->saveFlag(Heartbeat::FLAG, time());
    check($operations->report()['cron']['current'], 'Fresh heartbeat and dispatch missed');

    $now = time();
    $attempt = ['ip' => '192.0.2.90', 'ip_prefix' => '192.0.2.0/24', 'channel' => 'web'];
    $logins = $objects->get(Login::class);
    $logins->insert($attempt + [
        'kind' => 'customer', 'outcome' => Login::OUTCOME_SUCCESS, 'username_hash' => hash('sha256', 'fixture'),
    ]);
    check($logins->count($attempt, $now - 60) === 1, 'Login attempt missing');
    check($logins->count($attempt + ['outcome' => Login::FAILED], $now - 60) === 0, 'Successful login counted as failed');
    $checkout = $objects->get(Checkout::class);
    $attemptId = $checkout->insert($attempt);
    $checkout->insert(['channel' => 'admin', 'outcome' => Checkout::OUTCOME_FAILED] + $attempt);
    $checkout->insert(['created_at' => gmdate('Y-m-d H:i:s', $now - 120), 'outcome' => Checkout::OUTCOME_FAILED] + $attempt);
    $filter = ['ip' => $attempt['ip'], 'outcome' => Checkout::OUTCOME_FAILED];
    check($checkout->count($filter, $now - 60) === 0, 'Admin or expired checkout counted');
    check($checkout->count($filter, $now - 120) === 1, 'Checkout at the exact window boundary missed');
    $checkout->updateById($attemptId, ['outcome' => Checkout::OUTCOME_PLACED]);
    check($checkout->count($attempt + ['outcome' => Checkout::OUTCOME_PLACED], $now - 60) === 1, 'Order result missing');
    check(!$checkout->count($attempt + ['outcome' => Checkout::OUTCOME_ATTEMPTED], $now - 60), 'Stale checkout state');
    $objects->get(\SamJUK\SecurityAccount\Cron\Daily::class)->execute();
    $objects->get(\SamJUK\SecurityFraud\Cron\Daily::class)->execute();
    $current = $operations->report();
    check($current['scans']['account']['status'] === 'complete' && $current['scans']['fraud']['last_success'], 'Daily runs missing');
    $history = $objects->get(ScanHistory::class);
    $scope = $objects->create(\Magento\Framework\App\MutableScopeConfig::class);
    $scope->setValue('samjuk_security_ratelimit/general/enabled', '1');
    $scope->setValue('samjuk_security_ratelimit/honeypot/enabled', '1');
    $scope->setValue('samjuk_security_ratelimit/honeypot/slug', 'short');
    $config = $objects->create(\SamJUK\SecurityRatelimit\Model\Config::class, ['scopeConfig' => $scope]);
    check($config->isHoneypotEnabled() && $config->getHoneypotSlug() === '', 'Invalid slug fixture unavailable');
    $history->run('robots', static fn () => true);
    $objects->create(\SamJUK\SecurityRatelimit\Cron\RobotsCheck::class, ['config' => $config])->execute();
    check($history->read('robots')['status'] === 'incomplete', 'Invalid honeypot setting left stale success');
    $history->run('account', static fn () => false);
    $partial = $operations->report()['scans']['account'];
    check($partial['status'] === 'incomplete' && $partial['last_success'] === $current['scans']['account']['last_success'],
        'Partial scan lost last success');

    check(!$drifts->latestOpen('cron_jobs'), 'Unexpected open cron jobs after install');
    check(!$audit->scan('cron_jobs'), 'Unexpected changes to cron jobs after install');
    $block = $objects->create(Block::class);
    $block->setData([
        'identifier' => 'suite_check_' . bin2hex(random_bytes(6)),
        'title' => 'Original',
        'content' => 'Release check',
        'stores' => [0],
        'is_active' => 0,
    ]);
    $objects->get(BlockRepositoryInterface::class)->save($block);
    $id = (string) $block->getId();
    $save = $drifts->fetch(false, 1, 'cms_block')[0] ?? [];
    check(($save['entity_id'] ?? null) === $id && $save['status'] === 'expected', 'CMS save missing');
    check($save['actor']['via'] === 'cli', 'Wrong save actor');
    check(!$audit->scan('cms_block', [$id]), 'Ordinary save opened drift');

    $db->update($resource->getTableName('cms_block'), ['title' => 'Revised'], ['block_id = ?' => $id]);
    $changes = $audit->scan('cms_block', [$id]);
    check(count($changes) === 1, 'Expected one change');
    $driftId = $changes[0]['drift_id'];
    $diff = $drifts->get($driftId)['diff'];
    check($diff === ['title' => ['after' => 'Revised', 'before' => 'Original']], 'Incorrect title diff');
    check(!$audit->scan('cms_block', [$id]), 'Repeated scan duplicated drift');
    check($drifts->get($driftId)['status'] === 'open', 'Scan closed drift');
    check($operations->report()['findings']['Audit']['open'] === $initial['findings']['Audit']['open'] + 1, 'Open drift missing');
    $actor = $objects->get(ActorResolver::class)->resolve();
    $db->update($resource->getTableName('cms_block'), ['title' => 'Revised again'], ['block_id = ?' => $id]);
    try {
        $audit->acknowledge($driftId, 'Stale fixture', $actor);
        throw new RuntimeException('Accepted an unseen CMS revision');
    } catch (\Magento\Framework\Exception\LocalizedException $exception) {
        check($drifts->get($driftId)['status'] === 'open', 'Stale review closed the drift');
    }
    $latest = $audit->scan('cms_block', [$id]);
    check(count($latest) === 1, 'Second CMS revision missing');
    check($audit->acknowledge($latest[0]['drift_id'], 'Checked fixture', $actor) === 2, 'Incomplete review');
    check($drifts->get($latest[0]['drift_id'])['status'] === 'acknowledged', 'Latest revision still open');
    $row = $drifts->get($driftId);
    check($row['status'] === 'acknowledged' && $row['note'] === 'Checked fixture', 'Missing review record');
    check(!$audit->scan('cms_block', [$id]), 'Acknowledgement did not update the snapshot');

    $list = $objects->get(BlocklistRepository::class);
    $entry = ['type' => 'IP', 'value' => '192.0.2.77'];
    check($list->importFromArray(['entries' => [$entry]]) === 1, 'Cannot add fixture IP');
    try {
        $list->importFromArray(['entries' => [['type' => 'IP']]], false);
        throw new RuntimeException('Invalid replacement accepted');
    } catch (InvalidArgumentException) {
        check($list->getByTypeAndValue('IP', $entry['value'])->isActive(), 'Invalid import cleared list');
    }
    $entry['value'] = '192.0.2.78';
    check($list->importFromArray(['entries' => [$entry]], false) === 1, 'Cannot replace list');
    check(array_column($list->exportToArray()['entries'], 'value') === [$entry['value']], 'Wrong replacement');

    $queue = $objects->get(AlertQueue::class);
    $queueId = $queue->enqueue(null, 'email', []);
    check($objects->get(Dispatcher::class)->deliver($queueId) === 'skipped', 'Disabled email sent');
    check($db->fetchOne($db->select()->from($queue->getMainTable(), ['status'])
        ->where('queue_id = ?', $queueId)) === AlertQueue::STATUS_CANCELLED, 'Retry still queued');

    $private = 'test-private@example.test';
    $failed = $queue->enqueue(null, 'email', ['address' => $private]);
    check($operations->report()['alerts']['email']['pending'] === 1, 'Queue count missing');
    $db->update($queue->getMainTable(), ['created_at' => gmdate('Y-m-d H:i:s', time() - 90000)], ['queue_id = ?' => $failed]);
    $queue->markFailed($failed, $private);
    $report = $operations->report();
    check($report['alerts']['email']['failed'] === 1 && $report['alerts']['email']['pending'] === 0, 'Failure count missing');
    check($report['findings']['Audit']['open'] === $initial['findings']['Audit']['open'], 'Closed drift still counted');
    $json = json_encode($report, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    foreach ([$private, $attempt['ip'], 'Revised', '192.0.2.78', BP] as $value) {
        check(!str_contains($json, $value), 'Diagnostic report contained private fixture data');
    }

    $integrity = $objects->get(IntegrityDrifts::class);
    $path = 'fixture/' . $id;
    $hash = hash('sha256', $path);
    $integrity->record('manifest', $path, 'changed', 'HIGH', null, $hash, detail: [
        'after' => ['hash' => $hash, 'mode' => '0640'],
    ]);
    check($integrity->exists('manifest', $path, 'changed', $hash, mode: '0640'), 'Manifest repeat missed');
    check(!$integrity->exists('manifest', $path, 'changed', $hash, mode: '0600'), 'Mode change missed');
    $integrity->record('manifest', $path, 'removed', 'HIGH', $hash, null);
    check(!$integrity->exists('manifest', $path, 'changed', $hash, mode: '0640'), 'Restored file missed');

    $first = $integrity->record('package', $path, 'changed', 'HIGH', null, $hash);
    $second = $integrity->record('package', $path, 'changed', 'HIGH', $hash, hash('sha256', 'second'));
    $objects->get(DriftAcknowledger::class)->acknowledge($first, 'Fixture', 'cli');
    check($integrity->get($first)['status'] === 'acknowledged', 'Package review missing');
    check($integrity->get($second)['status'] === 'open', 'Unreviewed package change closed');

    $scripts = $objects->get(Script::class);
    $key = Script::itemKey('script', 'example.test/check.js');
    $route = '/fixture-' . $id;
    $scripts->record($route, [
        'kind' => 'script', 'item_key' => $key, 'host' => 'example.test', 'path' => '/check.js',
        'value_hash' => hash('sha256', 'example.test/check.js'), 'preview' => 'fixture',
    ], 'scan', 'new');
    $item = static fn () => $db->fetchRow($db->select()->from($scripts->getMainTable())
        ->where('route = ?', $route)->where('item_key = ?', $key));
    $scripts->approve((int) $item()['script_id'], 'Fixture', 'cli');
    $scripts->recordFromReport($route, 'example.test', '/check.js');
    check($item()['status'] === 'approved', 'Repeated report cleared approval');
    $scripts->markRemoved($route, [$key]);
    check($item()['status'] === 'removed', 'Missing removal');
    $scripts->recordFromReport($route, 'example.test', '/check.js');
    check($item()['status'] === 'new' && $item()['approved_by'] === null, 'Report failed to reopen script');

    $configTable = $resource->getTableName('core_config_data');
    $path = 'payment/suite_fixture/api_key';
    $provider = $objects->get(ConfigProvider::class);
    $key = ConfigProvider::entityId('default', 0, $path);
    foreach (['default' => 0, 'stores' => 1] as $level => $scopeId) {
        $db->insert($configTable, [
            'scope' => $level, 'scope_id' => $scopeId, 'path' => $path, 'value' => 'fixture-' . $level,
        ]);
    }
    $values = iterator_to_array($provider->snapshot([$key]));
    check(array_keys($values) === [$key], 'Targeted scan included another scope');
    check(str_starts_with($values[$key]['value'], 'hmac:'), 'Payment setting stored as plain text');
    $storeKey = ConfigProvider::entityId('stores', 1, $path);
    $storeValues = iterator_to_array($provider->snapshot([$storeKey]));
    check(array_keys($storeValues) === [$storeKey], 'Store setting missing or mixed with default scope');
    check(str_starts_with($storeValues[$storeKey]['value'], 'hmac:')
        && $storeValues[$storeKey]['value'] !== $values[$key]['value'], 'Wrong store setting');
    $markup = 'design/head/suite_fixture';
    $markupId = ConfigProvider::entityId('default', 0, $markup);
    $db->insert($configTable, ['scope' => 'default', 'scope_id' => 0, 'path' => $markup, 'value' => '<title>Fixture</title>']);
    check($provider->content([$key, $storeKey, $markupId]) === [$markupId => ['value' => '<title>Fixture</title>']],
        'Only the design field should be included in markup');
    $db->update($configTable, ['value' => 'replacement'], ['path = ?' => $path, 'scope = ?' => 'default']);
    $changed = iterator_to_array($provider->snapshot([$key]));
    check($changed[$key]['value'] !== $values[$key]['value'], 'Payment setting change missed');

    check(iterator_to_array($provider->snapshot([$storeKey])) === $storeValues, 'Default change altered store snapshot');

    $roles = $resource->getTableName('authorization_role');
    $rules = $resource->getTableName('authorization_rule');
    $users = $resource->getTableName('admin_user');
    $db->insert($users, ['username' => 'suite_' . bin2hex(random_bytes(6)), 'is_active' => 0, 'password' => 'fixture']);
    $userId = (int) $db->lastInsertId($users);
    $db->insert($roles, ['role_type' => 'G', 'role_name' => 'Fixture']);
    $roleId = (int) $db->lastInsertId($roles);
    $db->insert($roles, [
        'role_type' => 'U', 'parent_id' => $roleId, 'user_id' => $userId,
        'user_type' => \Magento\Authorization\Model\UserContextInterface::USER_TYPE_ADMIN,
    ]);
    $db->insert($rules, ['role_id' => $roleId, 'resource_id' => 'Magento_Cms::block', 'permission' => 'deny']);
    $role = static fn () => iterator_to_array($objects->get(AclRoleProvider::class)->snapshot([$roleId]))[$roleId];
    $user = static fn () => iterator_to_array($objects->get(AdminUserProvider::class)->snapshot([$userId]))[$userId];
    $before = $user();
    check($before['role_id'] === (string) $roleId && $role()['user_ids'] === [(string) $userId], 'Missing membership');
    check(str_starts_with($before['password'], 'hmac:'), 'Admin credential field was not redacted');
    check($role()['resources'] === [], 'Denied permission reported as granted');
    $db->update($users, ['lognum' => 2, 'reload_acl_flag' => 1], ['user_id = ?' => $userId]);
    check($user() === $before, 'Login bookkeeping changed the admin snapshot');
    $db->update($rules, ['permission' => 'allow'], ['role_id = ?' => $roleId]);
    check($role()['resources'] === ['Magento_Cms::block'], 'New grant missing');
    $db->delete($roles, ['parent_id = ?' => $roleId, 'user_id = ?' => $userId]);
    check($role()['user_ids'] === [] && $user()['role_id'] === null, 'Removed membership retained');

    $seen = $objects->get(IntegrationIpSeen::class);
    $now = time();
    $seen->touch(42, '192.0.2.10', IntegrationIpSeen::WINDOW_SECONDS, $now - 31 * 86400);
    $seen->touch(42, '192.0.2.11', IntegrationIpSeen::WINDOW_SECONDS, $now);
    $seen->purgeExpired();
    $ips = $db->fetchCol($db->select()->from(
        $resource->getTableName('samjuk_security_webapi_integration_ip_seen'),
        ['ip']
    )->where('integration_id = ?', 42));
    check($ips === ['192.0.2.11'], 'IP retention failed');
} finally {
    $db->rollBack();
}
check(!$drifts->get($driftId), 'Fixture rollback failed');

$paths = [
    BaseConfig::XML_PATH_SLACK_WEBHOOK_URL => 'getSlackWebhookUrl',
    BaseConfig::XML_PATH_WEBHOOK_URL => 'getWebhookUrl',
];
$table = $resource->getTableName('core_config_data');
$read = static fn (string $path) => $db->fetchOne(
    $db->select()->from($table, 'value')->where('scope = ?', 'default')->where('scope_id = ?', 0)->where('path = ?', $path)
);
$settings = $objects->get(ReinitableConfigInterface::class);
$base = $objects->get(BaseConfig::class);
$db->beginTransaction();
try {
    foreach ($paths as $path => $getter) {
        $field = $structure->getElement($path);
        check($field->getType() === 'obscure' && $field->getBackendModel() instanceof Encrypted, "Unmasked $path");
        check($objects->get(TypePool::class)->isPresent($path, TypePool::TYPE_SENSITIVE), "Exportable $path");
        $db->insertOnDuplicate($table, [
            'scope' => 'default', 'scope_id' => 0, 'path' => $path, 'value' => "https://example.invalid/$getter",
        ], ['value']);
    }
    $events = $resource->getTableName('samjuk_security_events');
    $countChanges = static fn () => (int) $db->fetchOne(
        $db->select()->from($events, ['COUNT(*)'])->where('event_type = ?', 'suite.config.changed')
    );
    $patch = $objects->create(EncryptWebhookUrls::class);
    $patch->apply();
    $encrypted = array_map($read, array_keys($paths));
    $patch->apply();
    check($encrypted === array_map($read, array_keys($paths)), 'Repeat migration changed ciphertext');
    $before = $countChanges();
    $form = $objects->create(\Magento\Config\Model\Config::class);
    foreach ([...array_keys($paths), BaseConfig::XML_PATH_INSTALL_SECRET, BaseConfig::XML_PATH_WEBHOOK_SECRET] as $path) {
        $form->setDataByPath($path, '******');
    }
    $form->save();
    check($countChanges() === $before, 'Unchanged encrypted fields triggered an alert');
    foreach ($paths as $path => $getter) {
        $url = "https://example.invalid/$getter";
        check($read($path) !== $url && $base->$getter() === $url, "Migration failed for $path");
        $save = static function (string $value) use ($objects, $path, $settings): void {
            $admin = $objects->create(\Magento\Config\Model\Config::class);
            $admin->setDataByPath($path, $value);
            $admin->save();
            $settings->reinit();
        };
        $before = $countChanges();
        $save($url . '/admin');
        check($countChanges() === $before + 1, "Missing replacement alert for $path");
        $saved = $read($path);
        check($saved !== $url . '/admin' && $base->$getter() === $url . '/admin', "Admin save failed for $path");
        $save('******');
        check($countChanges() === $before + 1, "Mask triggered an alert for $path");
        check($saved === $read($path) && $base->$getter() === $url . '/admin', "Mask replaced $path");
        $save('');
        check($countChanges() === $before + 2, "Missing clear alert for $path");
        check(!$read($path) && $base->$getter() === null, "Admin clear failed for $path");
        $writer = $objects->get(WriterInterface::class);
        $writer->save($path, $url . '/new');
        $settings->reinit();
        check($read($path) !== $url . '/new' && $base->$getter() === $url . '/new', "Direct save failed for $path");
        $before = $countChanges();
        $reset = $objects->create(\Magento\Config\Model\Config::class);
        $reset->setSection('samjuk_security');
        $field = basename($path);
        $reset->setGroups(['alerting' => ['fields' => [$field => ['inherit' => 1]]]]);
        $reset->save();
        check($read($path) === false && $countChanges() === $before + 1, "Missing reset alert for $path");
        $writer->save($path, $url);
        $writer->save($path, '');
        $settings->reinit();
        check($base->$getter() === null, "Could not clear $path");
    }
} finally {
    $db->rollBack();
    $settings->reinit();
}
