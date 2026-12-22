<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Plugin;

use Magento\Config\Model\ResourceModel\Config;
use Magento\Framework\App\Config\ScopeConfigInterface;
use SamJUK\SecurityAudit\Service\ChangeRecorder;

/**
 * WriterInterface and direct saveConfig()/deleteConfig() callers (data patches, 2FA, extensions)
 * skip Value models and their events.
 */
class ConfigResource
{
    public function __construct(
        private readonly ChangeRecorder $recorder
    ) {
    }

    public function beforeSaveConfig(
        Config $subject,
        $path,
        $value,
        $scope = ScopeConfigInterface::SCOPE_TYPE_DEFAULT,
        $scopeId = 0
    ): void {
        $this->recorder->config(ChangeRecorder::BEFORE, (string) $scope, $scopeId, (string) $path);
    }

    public function afterSaveConfig(
        Config $subject,
        $result,
        $path,
        $value,
        $scope = ScopeConfigInterface::SCOPE_TYPE_DEFAULT,
        $scopeId = 0
    ) {
        $this->recorder->config(ChangeRecorder::AFTER, (string) $scope, $scopeId, (string) $path);
        return $result;
    }

    public function beforeDeleteConfig(
        Config $subject,
        $path,
        $scope = ScopeConfigInterface::SCOPE_TYPE_DEFAULT,
        $scopeId = 0
    ): void {
        $this->recorder->config(ChangeRecorder::BEFORE, (string) $scope, $scopeId, (string) $path);
    }

    public function afterDeleteConfig(
        Config $subject,
        $result,
        $path,
        $scope = ScopeConfigInterface::SCOPE_TYPE_DEFAULT,
        $scopeId = 0
    ) {
        $this->recorder->config(ChangeRecorder::AFTER, (string) $scope, $scopeId, (string) $path);
        return $result;
    }
}
