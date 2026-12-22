<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Observer;

use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Magento\User\Model\User;
use SamJUK\SecurityAudit\Service\ChangeRecorder;

/**
 * admin_user_save_before / admin_user_save_after (User::$_eventPrefix = 'admin_user').
 * admin_user_delete_* never fires: the User resource overrides delete() without calling
 * afterDelete() on the model, so deletes are caught by Plugin\UserResource.
 */
class AdminUserSave implements ObserverInterface
{
    public function __construct(
        private readonly ChangeRecorder $recorder
    ) {
    }

    public function execute(Observer $observer): void
    {
        $user = $observer->getEvent()->getData('data_object');
        if (!$user instanceof User || !$user->getId()) {
            return;
        }
        $phase = str_ends_with((string) $observer->getEvent()->getName(), '_before') ? ChangeRecorder::BEFORE : ChangeRecorder::AFTER;
        $this->recorder->adminUser($phase, (int) $user->getId());
    }
}
