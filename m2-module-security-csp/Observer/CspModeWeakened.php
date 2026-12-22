<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Observer;

use Magento\Backend\Model\Auth\Session as AdminSession;
use Magento\Framework\App\Area;
use Magento\Framework\App\Config\Value;
use Magento\Framework\App\State;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use SamJUK\SecurityCsp\Service\ModeGuard;

class CspModeWeakened implements ObserverInterface
{
    public function __construct(
        private readonly ModeGuard $guard,
        private readonly AdminSession $adminSession,
        private readonly State $appState
    ) {
    }

    public function execute(Observer $observer): void
    {
        $value = $observer->getEvent()->getData('config_data');
        if (!$value instanceof Value || !ModeGuard::isWatched((string) $value->getPath())) {
            return;
        }
        $this->guard->recordSave(
            (string) $value->getPath(),
            (string) ($value->getScope() ?: 'default'),
            (int) $value->getScopeId(),
            $value->getOldValue(),
            $value->getValue(),
            $this->actor()
        );
    }

    private function actor(): string
    {
        if (PHP_SAPI === 'cli') {
            return 'saved from cli:' . (get_current_user() ?: 'unknown');
        }
        try {
            if ($this->appState->getAreaCode() === Area::AREA_ADMINHTML && ($user = $this->adminSession->getUser())) {
                return 'saved by admin ' . $user->getUserName();
            }
        } catch (\Throwable) {
        }
        return 'saved in area ' . $this->area();
    }

    private function area(): string
    {
        try {
            return $this->appState->getAreaCode();
        } catch (\Throwable) {
            return 'unknown';
        }
    }
}
