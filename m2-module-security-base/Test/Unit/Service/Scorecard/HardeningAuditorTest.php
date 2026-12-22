<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service\Scorecard;

use Magento\Backend\Helper\Data as BackendHelper;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\MaintenanceMode;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\App\State;
use Magento\Framework\DB\Adapter\AdapterInterface;
use Magento\Framework\DB\Select;
use Magento\Framework\FlagManager;
use Magento\Framework\Module\Manager as ModuleManager;
use Magento\Store\Api\Data\WebsiteInterface;
use Magento\Store\Model\StoreManagerInterface;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Service\Scorecard\Acknowledgements;
use SamJUK\SecurityBase\Service\Scorecard\HardeningAuditor;

class HardeningAuditorTest extends TestCase
{
    private Acknowledgements $reviews;
    private array $config = [];
    private array $websiteConfig = [];
    private array $deployment = [];
    private array $maintenanceIps = [];
    private array $staleAdmins = [];
    private AdapterInterface&MockObject $connection;

    protected function setUp(): void
    {
        $stored = [];
        $flags = $this->createStub(FlagManager::class);
        $flags->method('saveFlag')->willReturnCallback(static function ($code, $value) use (&$stored) {
            $stored = $value;
            return true;
        });
        $flags->method('getFlagData')->willReturnCallback(static function () use (&$stored) {
            return $stored;
        });
        $this->reviews = new Acknowledgements($flags);
        $this->config = [
            'admin/security/use_form_key' => '1',
            'admin/security/lockout_failures' => '6',
            'admin/security/lockout_threshold' => '30',
            'admin/security/session_lifetime' => '900',
            'web/secure/use_in_frontend' => '1',
            'web/secure/use_in_adminhtml' => '1',
            'web/secure/base_url' => 'https://example.test/',
        ];
        $this->connection = $this->createMock(AdapterInterface::class);
    }

    public function testLockoutDisabledFails(): void
    {
        $this->config['admin/security/lockout_failures'] = '0';

        $result = $this->find('admin_lockout');

        $this->assertSame(HardeningAuditor::STATUS_FAIL, $result['status']);
        $this->assertSame('high', $result['severity']);
    }

    public function testLenientLockoutWarns(): void
    {
        $this->config['admin/security/lockout_failures'] = '20';

        $this->assertSame(HardeningAuditor::STATUS_WARNING, $this->find('admin_lockout')['status']);
    }

    public function testSaneLockoutPasses(): void
    {
        $this->assertSame(HardeningAuditor::STATUS_PASS, $this->find('admin_lockout')['status']);
    }

    public function testRecurringFindingRequiresFreshAcknowledgement(): void
    {
        $this->config['admin/security/lockout_failures'] = '0';
        $this->reviews->acknowledge($this->find('admin_lockout'), 'admin');
        self::assertTrue($this->reviews->isAcknowledged($this->find('admin_lockout')));
        $this->config['admin/security/lockout_failures'] = '6';
        self::assertSame('pass', $this->find('admin_lockout')['status']);
        $this->config['admin/security/lockout_failures'] = '0';
        self::assertFalse($this->reviews->isAcknowledged($this->find('admin_lockout')));
    }

    public function testPhpFloorMatchesTheSuite(): void
    {
        $this->assertSame('8.2.0', HardeningAuditor::MIN_PHP_VERSION);
        $expected = version_compare(PHP_VERSION, '8.2.0', '<') ? HardeningAuditor::STATUS_FAIL : HardeningAuditor::STATUS_PASS;
        $this->assertSame($expected, $this->find('php_version')['status']);
    }

    public function testMaintenanceIpsComeFromMaintenanceMode(): void
    {
        $this->maintenanceIps = ['203.0.113.10', '10.0.0.0/8'];
        $this->assertSame(HardeningAuditor::STATUS_WARNING, $this->find('maintenance_ips')['status']);

        $this->maintenanceIps = ['203.0.113.10'];
        $this->assertSame(HardeningAuditor::STATUS_PASS, $this->find('maintenance_ips')['status']);
    }

    public function testWebsiteOverrideDisablingHttpsFails(): void
    {
        $this->websiteConfig['web/secure/use_in_frontend'] = '0';

        $result = $this->find('https');

        $this->assertSame(HardeningAuditor::STATUS_FAIL, $result['status']);
        $this->assertStringContainsString('website base', $result['message']);
    }

    public function testDisabledUrlSecretKeysFails(): void
    {
        $this->config['admin/security/use_form_key'] = '0';

        $this->assertSame(HardeningAuditor::STATUS_FAIL, $this->find('admin_url_secret_keys')['status']);
    }

    public function testCheckoutCspReportOnlyFails(): void
    {
        $this->assertSame(HardeningAuditor::STATUS_PASS, $this->find('checkout_csp')['status']);

        $this->websiteConfig['csp/mode/storefront_checkout_index_index/report_only'] = '1';
        $this->assertSame(HardeningAuditor::STATUS_FAIL, $this->find('checkout_csp')['status']);
    }

    public function testBackpressureNeedsConfigAndLogger(): void
    {
        $this->config['sales/backpressure/enabled'] = '1';
        $this->assertSame(HardeningAuditor::STATUS_WARNING, $this->find('backpressure')['status']);

        $this->deployment['backpressure/logger/type'] = 'redis';
        $this->assertSame(HardeningAuditor::STATUS_PASS, $this->find('backpressure')['status']);
    }

    public function testGraphQlIntrospection(): void
    {
        $this->assertSame(HardeningAuditor::STATUS_WARNING, $this->find('graphql_introspection')['status']);

        $this->deployment['graphql/disable_introspection'] = true;
        $this->assertSame(HardeningAuditor::STATUS_PASS, $this->find('graphql_introspection')['status']);
    }

    public function testIntegrationBearerWarnsWithActiveTokenCount(): void
    {
        $this->assertSame(HardeningAuditor::STATUS_PASS, $this->find('integration_bearer')['status']);

        $this->config['oauth/consumer/enable_integration_as_bearer'] = '1';
        $this->connection->method('fetchOne')->willReturn('2');
        $result = $this->find('integration_bearer');

        $this->assertSame(HardeningAuditor::STATUS_WARNING, $result['status']);
        $this->assertStringContainsString('2 integration(s)', $result['message']);
    }

    public function testStaleAdminsAreListed(): void
    {
        $this->assertSame(HardeningAuditor::STATUS_PASS, $this->find('stale_admins')['status']);

        $this->staleAdmins = ['olduser'];
        $result = $this->find('stale_admins');

        $this->assertSame(HardeningAuditor::STATUS_WARNING, $result['status']);
        $this->assertStringContainsString('olduser', $result['message']);
    }

    public function testDocrootIsSkippedFromCli(): void
    {
        $this->assertSame(HardeningAuditor::STATUS_SKIPPED, $this->find('docroot')['status']);
    }

    public function testRemovedChecksAreGone(): void
    {
        $ids = array_column($this->audit(), 'id');

        $this->assertNotContains('database_prefix', $ids);
        $this->assertNotContains('password_lifetime', $ids);
        $this->assertSame($ids, array_unique($ids));
    }

    public function testPassingChecksCarryNoRecommendation(): void
    {
        foreach ($this->audit() as $result) {
            if ($result['status'] === HardeningAuditor::STATUS_PASS) {
                $this->assertSame('', $result['recommendation'], $result['id']);
            }
        }
    }

    private function find(string $id): array
    {
        foreach ($this->audit() as $result) {
            if ($result['id'] === $id) {
                return $result;
            }
        }
        $this->fail("No result for check $id");
    }

    private function audit(): array
    {
        $backendHelper = $this->createMock(BackendHelper::class);
        $backendHelper->method('getAreaFrontName')->willReturn('backend');

        $scopeConfig = $this->createMock(ScopeConfigInterface::class);
        $scopeConfig->method('getValue')->willReturnCallback(
            fn (string $path, string $scope = 'default') => $scope === 'websites'
                ? ($this->websiteConfig[$path] ?? $this->config[$path] ?? null)
                : ($this->config[$path] ?? null)
        );
        $scopeConfig->method('isSetFlag')->willReturnCallback(fn (string $path) => (bool) ($this->config[$path] ?? false));

        $deploymentConfig = $this->createMock(DeploymentConfig::class);
        $deploymentConfig->method('get')->willReturnCallback(
            fn (string $path, $default = null) => $this->deployment[$path] ?? $default
        );

        $moduleManager = $this->createMock(ModuleManager::class);
        $moduleManager->method('isEnabled')->willReturn(true);

        $maintenanceMode = $this->createMock(MaintenanceMode::class);
        $maintenanceMode->method('getAddressInfo')->willReturnCallback(fn () => $this->maintenanceIps);

        $website = $this->createMock(WebsiteInterface::class);
        $website->method('getId')->willReturn(1);
        $website->method('getCode')->willReturn('base');
        $storeManager = $this->createMock(StoreManagerInterface::class);
        $storeManager->method('getWebsites')->willReturn([$website]);

        $select = $this->createMock(Select::class);
        foreach (['from', 'join', 'where', 'order'] as $method) {
            $select->method($method)->willReturnSelf();
        }
        $this->connection->method('select')->willReturn($select);
        $this->connection->method('fetchCol')->willReturnCallback(fn () => $this->staleAdmins);
        $resource = $this->createMock(ResourceConnection::class);
        $resource->method('getConnection')->willReturn($this->connection);
        $resource->method('getTableName')->willReturnArgument(0);

        $appState = $this->createMock(State::class);
        $appState->method('getMode')->willReturn(State::MODE_PRODUCTION);

        return (new HardeningAuditor(
            $backendHelper,
            $appState,
            $scopeConfig,
            $deploymentConfig,
            $moduleManager,
            $maintenanceMode,
            $storeManager,
            $resource,
            $this->createMock(HttpRequest::class),
            $this->reviews
        ))->runAudit();
    }
}
