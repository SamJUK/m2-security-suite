<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Plugin\Config;

use Magento\Config\Model\ResourceModel\Config;
use Magento\Framework\Encryption\EncryptorInterface;
use SamJUK\SecurityBase\Model\WebhookUrl;
use SamJUK\SecurityBase\Service\SelfWatch\ConfigChangeRecorder;

/**
 * WriterInterface and direct saveConfig() calls bypass backend models and the section event.
 */
class RecordDirectConfigWrite
{
    public function __construct(
        private readonly ConfigChangeRecorder $recorder,
        private readonly EncryptorInterface $encryptor
    ) {
    }

    public function beforeSaveConfig(Config $subject, $path, $value, ...$scope): ?array
    {
        if (!in_array($path, WebhookUrl::PATHS, true) || !WebhookUrl::isPlain((string) $value)) {
            return null;
        }
        return [$path, $this->encryptor->encrypt(trim($value)), ...$scope];
    }

    public function afterSaveConfig(Config $subject, $result, $path, $value = null)
    {
        if (ConfigChangeRecorder::isSuitePath((string) $path)) {
            $this->recorder->recordDirectWrite((string) $path, $value, false);
        }
        return $result;
    }

    public function afterDeleteConfig(Config $subject, $result, $path)
    {
        if (ConfigChangeRecorder::isSuitePath((string) $path)) {
            $this->recorder->recordDirectWrite((string) $path, null, true);
        }
        return $result;
    }
}
