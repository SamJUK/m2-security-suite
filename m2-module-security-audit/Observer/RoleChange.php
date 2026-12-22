<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Observer;

use Magento\Authorization\Model\Role;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use SamJUK\SecurityAudit\Service\ChangeRecorder;

/**
 * authorization_roles_{save,delete}_{before,after} (Role::$_eventPrefix = 'authorization_roles').
 */
class RoleChange implements ObserverInterface
{
    public function __construct(
        private readonly ChangeRecorder $recorder
    ) {
    }

    public function execute(Observer $observer): void
    {
        $role = $observer->getEvent()->getData('data_object');
        if (!$role instanceof Role || !$role->getId()) {
            return;
        }
        $phase = str_ends_with((string) $observer->getEvent()->getName(), '_before') ? ChangeRecorder::BEFORE : ChangeRecorder::AFTER;
        $this->recorder->role(
            $phase,
            (int) $role->getId(),
            $role->getRoleType() ? (string) $role->getRoleType() : null,
            $role->getUserType() !== null ? (int) $role->getUserType() : null,
            $role->getUserId() ? (int) $role->getUserId() : null
        );
    }
}
