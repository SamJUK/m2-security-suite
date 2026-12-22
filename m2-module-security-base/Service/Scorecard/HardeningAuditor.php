<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Scorecard;

use Magento\Backend\Helper\Data as BackendHelper;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\App\MaintenanceMode;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\App\State;
use Magento\Framework\Module\Manager as ModuleManager;
use Magento\Store\Model\ScopeInterface;
use Magento\Store\Model\StoreManagerInterface;

class HardeningAuditor
{
    public const STATUS_PASS = 'pass';
    public const STATUS_FAIL = 'fail';
    public const STATUS_WARNING = 'warning';
    public const STATUS_SKIPPED = 'skipped';

    public const MIN_PHP_VERSION = '8.2.0';
    private const STALE_ADMIN_DAYS = 90;

    public function __construct(
        private readonly BackendHelper $backendHelper,
        private readonly State $appState,
        private readonly ScopeConfigInterface $scopeConfig,
        private readonly DeploymentConfig $deploymentConfig,
        private readonly ModuleManager $moduleManager,
        private readonly MaintenanceMode $maintenanceMode,
        private readonly StoreManagerInterface $storeManager,
        private readonly ResourceConnection $resourceConnection,
        private readonly HttpRequest $request,
        private readonly Acknowledgements $acknowledgements
    ) {
    }

    /**
     * @return array<int, array{id: string, check: string, status: string, severity: string, message: string, recommendation: string}>
     */
    public function runAudit(): array
    {
        $results = [
            $this->checkAdminUrl(),
            $this->checkAdminUrlSecretKeys(),
            $this->checkAdminCaptcha(),
            $this->checkTwoFactorAuth(),
            $this->checkAdminSessionLifetime(),
            $this->checkAdminAccountLockout(),
            $this->checkStaleAdmins(),
            $this->checkDeployMode(),
            $this->checkDocroot(),
            $this->checkHttps(),
            $this->checkPhpVersion(),
            $this->checkEnvPermissions(),
            $this->checkPublicGitDirectory(),
            $this->checkEncryptionKey(),
            $this->checkSymlinks(),
            $this->checkPublicApiAccess(),
            $this->checkIntegrationBearerTokens(),
            $this->checkGraphQlIntrospection(),
            $this->checkBackpressure(),
            $this->checkCheckoutRecaptcha(),
            $this->checkCheckoutCsp(),
            $this->checkMaintenanceModeIps(),
        ];
        $this->acknowledgements->expireChanged($results);
        return $results;
    }

    private function checkAdminUrl(): array
    {
        return $this->backendHelper->getAreaFrontName() === 'admin'
            ? $this->result('admin_url', 'Admin URL', self::STATUS_FAIL, 'high',
                'Admin URL is set to the default "/admin" path.',
                'Change the admin URL to a custom path in env.php (backend > frontName).')
            : $this->result('admin_url', 'Admin URL', self::STATUS_PASS, 'high', 'Admin URL is using a custom path.');
    }

    private function checkAdminUrlSecretKeys(): array
    {
        return $this->scopeConfig->isSetFlag('admin/security/use_form_key')
            ? $this->result('admin_url_secret_keys', 'Admin URL Secret Keys', self::STATUS_PASS, 'high',
                'Secret keys are added to admin URLs.')
            : $this->result('admin_url_secret_keys', 'Admin URL Secret Keys', self::STATUS_FAIL, 'high',
                'Secret keys are not added to admin URLs, so admin GET actions can be triggered cross-site.',
                'Enable Stores > Configuration > Advanced > Admin > Security > Add Secret Key to URLs.');
    }

    private function checkAdminCaptcha(): array
    {
        return $this->scopeConfig->isSetFlag('admin/captcha/enable')
            ? $this->result('admin_captcha', 'Admin CAPTCHA', self::STATUS_PASS, 'medium', 'Admin CAPTCHA is enabled.')
            : $this->result('admin_captcha', 'Admin CAPTCHA', self::STATUS_WARNING, 'medium',
                'Admin CAPTCHA is disabled.',
                'Enable Stores > Configuration > Advanced > Admin > CAPTCHA > Enable CAPTCHA in Admin.');
    }

    private function checkTwoFactorAuth(): array
    {
        return $this->moduleManager->isEnabled('Magento_TwoFactorAuth')
            ? $this->result('two_factor_auth', '2FA Status', self::STATUS_PASS, 'critical',
                'Two-factor authentication module is enabled.')
            : $this->result('two_factor_auth', '2FA Status', self::STATUS_FAIL, 'critical',
                'Magento_TwoFactorAuth module is disabled.',
                'Enable two-factor authentication: bin/magento module:enable Magento_TwoFactorAuth');
    }

    private function checkAdminSessionLifetime(): array
    {
        $lifetime = (int) $this->scopeConfig->getValue('admin/security/session_lifetime');
        $message = sprintf('Admin session lifetime is %d seconds (%.1f hours).', $lifetime, $lifetime / 3600);

        return $lifetime > 43200
            ? $this->result('admin_session_lifetime', 'Admin Session Lifetime', self::STATUS_WARNING, 'medium',
                $message, 'Reduce admin session lifetime to 12 hours (43200 seconds) or less.')
            : $this->result('admin_session_lifetime', 'Admin Session Lifetime', self::STATUS_PASS, 'medium', $message);
    }

    private function checkAdminAccountLockout(): array
    {
        $failures = (int) $this->scopeConfig->getValue('admin/security/lockout_failures');
        $threshold = (int) $this->scopeConfig->getValue('admin/security/lockout_threshold');
        $recommendation = 'Set lockout failures between 1 and 10 and the lockout threshold between 1 and 30 minutes.';

        if ($failures <= 0 || $threshold <= 0) {
            return $this->result('admin_lockout', 'Admin Account Lockout', self::STATUS_FAIL, 'high',
                sprintf('Admin account lockout is disabled (%d failures, %d minutes).', $failures, $threshold),
                $recommendation);
        }

        $issues = [];
        if ($failures > 10) {
            $issues[] = sprintf('Lockout after %d failures is too lenient', $failures);
        }
        if ($threshold > 30) {
            $issues[] = sprintf('Lockout threshold of %d minutes is too long', $threshold);
        }

        return $issues
            ? $this->result('admin_lockout', 'Admin Account Lockout', self::STATUS_WARNING, 'medium',
                implode('. ', $issues) . '.', $recommendation)
            : $this->result('admin_lockout', 'Admin Account Lockout', self::STATUS_PASS, 'high',
                sprintf('Account lockout is configured: %d failures, %d minute threshold.', $failures, $threshold));
    }

    private function checkStaleAdmins(): array
    {
        $connection = $this->resourceConnection->getConnection();
        $usernames = $connection->fetchCol(
            $connection->select()
                ->from($this->resourceConnection->getTableName('admin_user'), ['username'])
                ->where('is_active = ?', 1)
                ->where('COALESCE(logdate, created) < DATE_SUB(NOW(), INTERVAL ? DAY)', self::STALE_ADMIN_DAYS)
                ->order('username')
        );

        return $usernames
            ? $this->result('stale_admins', 'Stale Admin Accounts', self::STATUS_WARNING, 'medium',
                sprintf('%d active admin account(s) have not logged in for %d days: %s.',
                    count($usernames), self::STALE_ADMIN_DAYS, implode(', ', $usernames)),
                'Deactivate or delete admin accounts that are no longer used.')
            : $this->result('stale_admins', 'Stale Admin Accounts', self::STATUS_PASS, 'medium',
                sprintf('Every active admin account has logged in within %d days.', self::STALE_ADMIN_DAYS));
    }

    private function checkDeployMode(): array
    {
        try {
            $mode = $this->appState->getMode();
        } catch (\Exception) {
            $mode = 'unknown';
        }

        return $mode === State::MODE_DEVELOPER
            ? $this->result('deploy_mode', 'Deploy Mode', self::STATUS_WARNING, 'high',
                'Application is running in developer mode.',
                'Switch to production mode for live environments: bin/magento deploy:mode:set production')
            : $this->result('deploy_mode', 'Deploy Mode', self::STATUS_PASS, 'high',
                sprintf('Application is running in %s mode.', $mode));
    }

    private function checkDocroot(): array
    {
        $script = PHP_SAPI === 'cli' ? false : realpath((string) $this->request->getServer('SCRIPT_FILENAME'));
        if ($script === false) {
            return $this->result('docroot', 'Web Document Root', self::STATUS_SKIPPED, 'critical',
                'The web document root can only be checked from a web request (open the admin Scorecard page).');
        }

        return $script === realpath(BP . '/index.php')
            ? $this->result('docroot', 'Web Document Root', self::STATUS_FAIL, 'critical',
                'The web server document root is the project root, which exposes app/etc, var and vendor.',
                'Point the web server document root at the pub/ directory.')
            : $this->result('docroot', 'Web Document Root', self::STATUS_PASS, 'critical',
                'The web server document root is pub/.');
    }

    private function checkHttps(): array
    {
        $issues = [];
        if (!$this->scopeConfig->isSetFlag('web/secure/use_in_adminhtml')) {
            $issues[] = 'HTTPS is not enforced for the admin';
        }
        $insecureScopes = $this->scopesWhere('web/secure/use_in_frontend', fn ($value) => !$value);
        if ($insecureScopes) {
            $issues[] = 'HTTPS is not enforced for the storefront (' . implode(', ', $insecureScopes) . ')';
        }
        $httpBaseUrls = $this->scopesWhere(
            'web/secure/base_url',
            fn ($value) => !str_starts_with(strtolower((string) $value), 'https://') && !str_starts_with((string) $value, '{{')
        );
        if ($httpBaseUrls) {
            $issues[] = 'The secure base URL is not https (' . implode(', ', $httpBaseUrls) . ')';
        }

        return $issues
            ? $this->result('https', 'HTTPS Enforcement', self::STATUS_FAIL, 'critical',
                implode('. ', $issues) . '.',
                'Enable HTTPS for admin and storefront in Stores > Configuration > General > Web > Base URLs (Secure).')
            : $this->result('https', 'HTTPS Enforcement', self::STATUS_PASS, 'critical',
                'HTTPS is enforced for both admin and storefront.');
    }

    private function checkPhpVersion(): array
    {
        $version = PHP_VERSION;

        return version_compare($version, self::MIN_PHP_VERSION, '<')
            ? $this->result('php_version', 'PHP Version', self::STATUS_FAIL, 'critical',
                sprintf('PHP %s is below the suite minimum of %s.', $version, self::MIN_PHP_VERSION),
                'Upgrade to a PHP version supported by both Magento and the suite.')
            : $this->result('php_version', 'PHP Version', self::STATUS_PASS, 'critical',
                sprintf('PHP %s meets the suite minimum.', $version));
    }

    private function checkEnvPermissions(): array
    {
        $perms = @fileperms(BP . '/app/etc/env.php');
        if ($perms === false) {
            return $this->result('env_permissions', 'File Permissions (env.php)', self::STATUS_WARNING, 'high',
                'Unable to read the permissions of app/etc/env.php.',
                'Manually verify permissions: ls -la app/etc/env.php');
        }

        $octal = substr(sprintf('%o', $perms), -4);
        $recommendation = 'Set permissions to 640 or stricter: chmod 640 app/etc/env.php';
        if ($perms & 0x0002) {
            return $this->result('env_permissions', 'File Permissions (env.php)', self::STATUS_FAIL, 'critical',
                sprintf('app/etc/env.php is world-writable (%s).', $octal), $recommendation);
        }
        if ($perms & 0x0004) {
            return $this->result('env_permissions', 'File Permissions (env.php)', self::STATUS_FAIL, 'high',
                sprintf('app/etc/env.php is world-readable (%s).', $octal), $recommendation);
        }

        return $this->result('env_permissions', 'File Permissions (env.php)', self::STATUS_PASS, 'high',
            sprintf('app/etc/env.php has appropriate permissions (%s).', $octal));
    }

    private function checkPublicGitDirectory(): array
    {
        return is_dir(BP . '/pub/.git')
            ? $this->result('public_git', 'Exposed .git Directory', self::STATUS_FAIL, 'high',
                'A .git directory exists inside pub/, where the web server can serve it.',
                'Remove pub/.git or deny access to it in the web server configuration.')
            : $this->result('public_git', 'Exposed .git Directory', self::STATUS_PASS, 'high',
                'No .git directory inside pub/.');
    }

    private function checkEncryptionKey(): array
    {
        $key = (string) $this->deploymentConfig->get('crypt/key', '');
        $recommendation = 'Generate a strong encryption key: bin/magento encryption:key:change';

        if (strlen($key) < 16) {
            return $this->result('encryption_key', 'Encryption Key', self::STATUS_FAIL, 'critical',
                'Encryption key is too short or not set.', $recommendation);
        }
        if (preg_match('/^(0+$|1234|abcd|test|default|magento|changeme|password)/i', $key)) {
            return $this->result('encryption_key', 'Encryption Key', self::STATUS_FAIL, 'critical',
                'Encryption key appears to use a default or weak value.', $recommendation);
        }

        return $this->result('encryption_key', 'Encryption Key', self::STATUS_PASS, 'critical',
            'Encryption key appears to be properly configured.');
    }

    private function checkSymlinks(): array
    {
        $scopes = $this->scopesWhere('dev/template/allow_symlink', fn ($value) => (bool) $value);

        return $scopes
            ? $this->result('template_symlinks', 'Symlink Templates', self::STATUS_WARNING, 'medium',
                sprintf('Template symlinks are enabled (%s).', implode(', ', $scopes)),
                'Disable symlink templates in Stores > Configuration > Advanced > Developer > Template Settings.')
            : $this->result('template_symlinks', 'Symlink Templates', self::STATUS_PASS, 'medium',
                'Template symlinks are disabled.');
    }

    private function checkPublicApiAccess(): array
    {
        return $this->scopeConfig->isSetFlag('webapi/webapisecurity/allow_insecure')
            ? $this->result('webapi_anonymous', 'REST Anonymous Access', self::STATUS_WARNING, 'medium',
                'Anonymous guest access to catalog and store REST endpoints is enabled.',
                'Disable Stores > Configuration > Services > Magento Web API > Web API Security > Allow Anonymous Guest Access.')
            : $this->result('webapi_anonymous', 'REST Anonymous Access', self::STATUS_PASS, 'medium',
                'Anonymous guest access to catalog and store REST endpoints is restricted.');
    }

    private function checkIntegrationBearerTokens(): array
    {
        $scopes = $this->scopesWhere('oauth/consumer/enable_integration_as_bearer', fn ($value) => (bool) $value);
        if (!$scopes) {
            return $this->result('integration_bearer', 'Integration Tokens as Bearer', self::STATUS_PASS, 'high',
                'Integration access tokens cannot be used as standalone bearer tokens.');
        }

        $connection = $this->resourceConnection->getConnection();
        $count = (int) $connection->fetchOne(
            $connection->select()
                ->from(['i' => $this->resourceConnection->getTableName('integration')], ['COUNT(DISTINCT i.integration_id)'])
                ->join(['t' => $this->resourceConnection->getTableName('oauth_token')], 't.consumer_id = i.consumer_id', [])
                ->where('t.type = ?', 'access')
                ->where('t.revoked = ?', 0)
        );

        return $this->result('integration_bearer', 'Integration Tokens as Bearer', self::STATUS_WARNING, 'high',
            sprintf('Integration access tokens are accepted as bearer tokens (%s) and %d integration(s) hold an active token.',
                implode(', ', $scopes), $count),
            'Disable Stores > Configuration > Services > OAuth > Consumer Settings > Allow OAuth Access Tokens to be used as standalone Bearer tokens, and revoke tokens that are not needed.');
    }

    private function checkGraphQlIntrospection(): array
    {
        return $this->deploymentConfig->get('graphql/disable_introspection')
            ? $this->result('graphql_introspection', 'GraphQL Introspection', self::STATUS_PASS, 'low',
                'GraphQL introspection is disabled.')
            : $this->result('graphql_introspection', 'GraphQL Introspection', self::STATUS_WARNING, 'low',
                'GraphQL introspection is enabled.',
                "Set 'graphql' => ['disable_introspection' => true] in app/etc/env.php.");
    }

    private function checkBackpressure(): array
    {
        $disabled = $this->scopesWhere('sales/backpressure/enabled', fn ($value) => !$value);
        $logger = (string) $this->deploymentConfig->get('backpressure/logger/type', '');

        $issues = [];
        if ($disabled) {
            $issues[] = sprintf('Order placement rate limiting is disabled (%s)', implode(', ', $disabled));
        }
        if ($logger === '') {
            $issues[] = 'No backpressure request logger is configured in env.php';
        }

        return $issues
            ? $this->result('backpressure', 'Order Placement Rate Limiting', self::STATUS_WARNING, 'medium',
                implode('. ', $issues) . '.',
                "Enable Stores > Configuration > Sales > Sales > Rate Limiting and set 'backpressure' => ['logger' => ['type' => 'redis', ...]] in app/etc/env.php.")
            : $this->result('backpressure', 'Order Placement Rate Limiting', self::STATUS_PASS, 'medium',
                sprintf('Order placement rate limiting is enabled with the %s logger.', $logger));
    }

    private function checkCheckoutRecaptcha(): array
    {
        $scopes = $this->scopesWhere('recaptcha_frontend/type_for/place_order', fn ($value) => (string) $value === '');

        return $scopes
            ? $this->result('checkout_recaptcha', 'Checkout reCAPTCHA', self::STATUS_WARNING, 'high',
                sprintf('reCAPTCHA is not enabled for Place Order (%s).', implode(', ', $scopes)),
                'Enable Stores > Configuration > Security > Google reCAPTCHA Storefront > Storefront > Enable for Checkout/Placing Order.')
            : $this->result('checkout_recaptcha', 'Checkout reCAPTCHA', self::STATUS_PASS, 'high',
                'reCAPTCHA is enabled for Place Order.');
    }

    private function checkCheckoutCsp(): array
    {
        $scopes = $this->scopesWhere('csp/mode/storefront_checkout_index_index/report_only', fn ($value) => (bool) $value);

        return $scopes
            ? $this->result('checkout_csp', 'Checkout CSP Mode', self::STATUS_FAIL, 'medium',
                sprintf('The checkout Content Security Policy is report-only (%s).', implode(', ', $scopes)),
                'Set csp/mode/storefront_checkout_index_index/report_only to 0 so the checkout CSP is enforced.')
            : $this->result('checkout_csp', 'Checkout CSP Mode', self::STATUS_PASS, 'medium',
                'The checkout Content Security Policy is enforced.');
    }

    private function checkMaintenanceModeIps(): array
    {
        $ips = array_filter(array_map('trim', $this->maintenanceMode->getAddressInfo()));
        if (!$ips) {
            return $this->result('maintenance_ips', 'Maintenance Mode IPs', self::STATUS_PASS, 'medium',
                'No maintenance mode exempt IPs are configured.');
        }

        foreach ($ips as $ip) {
            $broad = in_array($ip, ['0.0.0.0', '*', '0.0.0.0/0', '::/0'], true)
                || (preg_match('#/(\d+)$#', $ip, $matches) && (int) $matches[1] < 16);
            if ($broad) {
                return $this->result('maintenance_ips', 'Maintenance Mode IPs', self::STATUS_WARNING, 'medium',
                    sprintf('Maintenance mode exempt IPs contain an overly broad entry (%s).', $ip),
                    'Restrict exempt IPs to specific addresses: bin/magento maintenance:allow-ips <ip>');
            }
        }

        return $this->result('maintenance_ips', 'Maintenance Mode IPs', self::STATUS_PASS, 'medium',
            sprintf('Maintenance mode has %d specific exempt IP(s).', count($ips)));
    }

    /**
     * @return string[] labels of the scopes whose value matches $isFailing
     */
    private function scopesWhere(string $path, callable $isFailing): array
    {
        $scopes = [];
        if ($isFailing($this->scopeConfig->getValue($path))) {
            $scopes[] = 'default';
        }
        foreach ($this->storeManager->getWebsites() as $website) {
            $value = $this->scopeConfig->getValue($path, ScopeInterface::SCOPE_WEBSITES, $website->getId());
            if ($isFailing($value)) {
                $scopes[] = 'website ' . $website->getCode();
            }
        }

        return $scopes;
    }

    private function result(
        string $id,
        string $check,
        string $status,
        string $severity,
        string $message,
        string $recommendation = ''
    ): array {
        return [
            'id' => $id,
            'check' => $check,
            'status' => $status,
            'severity' => $severity,
            'message' => $message,
            'recommendation' => $status === self::STATUS_PASS ? '' : $recommendation,
        ];
    }
}
