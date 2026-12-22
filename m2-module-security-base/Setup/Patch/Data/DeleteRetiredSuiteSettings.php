<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Setup\Patch\Data;

use Magento\Framework\Setup\ModuleDataSetupInterface;
use Magento\Framework\Setup\Patch\DataPatchInterface;

/**
 * Config and cron history of the packages the 1.0 modules replaced (every job code in 0.9 that
 * 1.0 no longer declares). Deleted here, with raw deletes, because base runs before audit takes
 * its baseline: later, the deletions would show as drift, and through the config writer each
 * one would raise suite.config.changed. Magento never purges history for undeclared jobs, and
 * security:health would keep listing them.
 */
class DeleteRetiredSuiteSettings implements DataPatchInterface
{
    private const CONFIG_PREFIXES = [
        'samjuk_security_login/',
        'samjuk_security/customer_account/',
        'samjuk_security_carding/',
        'samjuk_security_traffic/',
        'samjuk_security/checkout_integrity/',
        'samjuk_security/risk_engine/',
        'samjuk_security/guest_fraud/',
        'samjuk_security/refund_fraud/',
        'samjuk_security_upload/',
        'samjuk_security/csp/',
        'samjuk_security/ratelimit/',
    ];

    private const CRON_JOBS = [
        'samjuk_security_2fa_check_compliance',
        'samjuk_security_account_activity_cleanup',
        'samjuk_security_address_clustering',
        'samjuk_security_address_fingerprint_cleanup',
        'samjuk_security_admin_user_scan',
        'samjuk_security_aggregate_daily',
        'samjuk_security_aggregate_hourly',
        'samjuk_security_api_aggregate_stats',
        'samjuk_security_api_analyze_traffic',
        'samjuk_security_api_cleanup_logs',
        'samjuk_security_carding_cleanup',
        'samjuk_security_checkout_integrity_cleanup',
        'samjuk_security_cleanup_hourly_metrics',
        'samjuk_security_csp_scan_inventory',
        'samjuk_security_federation_cleanup',
        'samjuk_security_federation_process_queue',
        'samjuk_security_federation_sync',
        'samjuk_security_geomap_cleanup',
        'samjuk_security_guest_tracking_cleanup',
        'samjuk_security_integration_scan',
        'samjuk_security_login_attempt_cleanup',
        'samjuk_security_refund_tracking_cleanup',
        'samjuk_security_role_scan',
        'samjuk_security_scan_cms_blocks',
        'samjuk_security_scan_cms_pages',
        'samjuk_security_scan_config',
        'samjuk_security_scan_email_templates',
        'samjuk_security_scan_files',
        'samjuk_security_traffic_analyze',
        'samjuk_security_traffic_cleanup',
    ];

    public function __construct(
        private readonly ModuleDataSetupInterface $setup
    ) {
    }

    public function apply(): self
    {
        $connection = $this->setup->getConnection();
        $config = $this->setup->getTable('core_config_data');
        foreach (self::CONFIG_PREFIXES as $prefix) {
            $connection->delete($config, ['path LIKE ?' => $prefix . '%']);
        }
        $connection->delete($this->setup->getTable('cron_schedule'), ['job_code IN (?)' => self::CRON_JOBS]);
        return $this;
    }

    public static function getDependencies(): array
    {
        return [];
    }

    public function getAliases(): array
    {
        return [];
    }
}
