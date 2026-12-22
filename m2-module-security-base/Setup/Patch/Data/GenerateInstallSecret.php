<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Setup\Patch\Data;

use Magento\Framework\App\Config\ReinitableConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\Setup\ModuleDataSetupInterface;
use Magento\Framework\Setup\Patch\DataPatchInterface;
use SamJUK\SecurityBase\Model\Config;

/**
 * Per-install secret for suite HMACs: 32 random bytes, hex, stored encrypted. Written with a
 * raw insert so installing does not raise a suite.config.changed event, then the config is
 * reloaded so the baseline patches later in the same setup:upgrade key their hashes with it.
 */
class GenerateInstallSecret implements DataPatchInterface
{
    public function __construct(
        private readonly ModuleDataSetupInterface $setup,
        private readonly EncryptorInterface $encryptor,
        private readonly ReinitableConfigInterface $config
    ) {
    }

    public function apply(): self
    {
        $connection = $this->setup->getConnection();
        $table = $this->setup->getTable('core_config_data');

        $existing = $connection->fetchOne(
            $connection->select()->from($table, ['value'])
                ->where('path = ?', Config::XML_PATH_INSTALL_SECRET)
                ->where('scope = ?', 'default')
                ->where('scope_id = ?', 0)
        );
        if ($existing) {
            return $this;
        }

        $connection->insertOnDuplicate(
            $table,
            [
                'scope' => 'default',
                'scope_id' => 0,
                'path' => Config::XML_PATH_INSTALL_SECRET,
                'value' => $this->encryptor->encrypt(bin2hex(random_bytes(32))),
            ],
            ['value']
        );
        $this->config->reinit();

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
