<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Setup\Patch\Data;

use Magento\Framework\App\DeploymentConfig;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\Setup\ModuleDataSetupInterface;
use Magento\Framework\Setup\Patch\DataPatchInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Service\InstallJitter;

/**
 * Stores the jitter seed derived from the install secret, so it is visible and can be re-rolled
 * in admin. Raw insert, like the install secret, so installing raises no config change event.
 */
class GenerateJitterSeed implements DataPatchInterface
{
    public function __construct(
        private readonly ModuleDataSetupInterface $setup,
        private readonly EncryptorInterface $encryptor,
        private readonly DeploymentConfig $deploymentConfig
    ) {
    }

    public function apply(): self
    {
        $connection = $this->setup->getConnection();
        $table = $this->setup->getTable('core_config_data');
        $stored = fn (string $path) => (string) $connection->fetchOne(
            $connection->select()->from($table, ['value'])
                ->where('path = ?', $path)
                ->where('scope = ?', 'default')
                ->where('scope_id = ?', 0)
        );

        if ($stored(InstallJitter::XML_PATH_SEED) !== '') {
            return $this;
        }

        $encrypted = $stored(Config::XML_PATH_INSTALL_SECRET);
        $secret = $encrypted !== '' ? (string) $this->encryptor->decrypt($encrypted) : '';
        if ($secret === '') {
            $secret = hash_hmac('sha256', 'samjuk_security/install_secret', (string) $this->deploymentConfig->get('crypt/key'));
        }

        $connection->insertOnDuplicate(
            $table,
            ['scope' => 'default', 'scope_id' => 0, 'path' => InstallJitter::XML_PATH_SEED, 'value' => InstallJitter::deriveSeed($secret)],
            ['value']
        );
        return $this;
    }

    public static function getDependencies(): array
    {
        return [GenerateInstallSecret::class];
    }

    public function getAliases(): array
    {
        return [];
    }
}
