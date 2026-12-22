<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Setup\Patch\Data;

use Magento\Framework\App\Config\ReinitableConfigInterface;
use Magento\Framework\Encryption\EncryptorInterface;
use Magento\Framework\Setup\ModuleDataSetupInterface;
use Magento\Framework\Setup\Patch\DataPatchInterface;
use SamJUK\SecurityBase\Model\WebhookUrl;

class EncryptWebhookUrls implements DataPatchInterface
{
    public function __construct(
        private readonly ModuleDataSetupInterface $setup,
        private readonly EncryptorInterface $encryptor,
        private readonly ReinitableConfigInterface $config
    ) {
    }

    public function apply(): self
    {
        $db = $this->setup->getConnection();
        $table = $this->setup->getTable('core_config_data');
        $rows = $db->fetchPairs(
            $db->select()->from($table, ['config_id', 'value'])->where('path IN (?)', WebhookUrl::PATHS)->forUpdate()
        );
        foreach ($rows as $id => $value) {
            if (WebhookUrl::isPlain((string) $value)) {
                $db->update($table, ['value' => $this->encryptor->encrypt(trim($value))], ['config_id = ?' => $id]);
            }
        }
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
