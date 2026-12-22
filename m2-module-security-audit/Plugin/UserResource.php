<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Plugin;

use Magento\Framework\Model\AbstractModel;
use Magento\User\Model\ResourceModel\User;
use SamJUK\SecurityAudit\Service\ChangeRecorder;

/**
 * Admin user writes that bypass the model save events: delete, role removal and lockout.
 */
class UserResource
{
    public function __construct(
        private readonly ChangeRecorder $recorder
    ) {
    }

    public function beforeDelete(User $subject, AbstractModel $user): void
    {
        if ($user->getId()) {
            $this->recorder->adminUser(ChangeRecorder::BEFORE, (int) $user->getId());
        }
    }

    public function afterDelete(User $subject, $result, AbstractModel $user)
    {
        if ($user->getId()) {
            $this->recorder->adminUser(ChangeRecorder::AFTER, (int) $user->getId(), true);
        }
        return $result;
    }

    public function beforeDeleteFromRole(User $subject, AbstractModel $user): void
    {
        if ($user->getUserId()) {
            $this->recorder->adminUser(ChangeRecorder::BEFORE, (int) $user->getUserId());
        }
    }

    public function afterDeleteFromRole(User $subject, $result, AbstractModel $user)
    {
        if ($user->getUserId()) {
            $this->recorder->adminUser(ChangeRecorder::AFTER, (int) $user->getUserId());
        }
        return $result;
    }

    public function afterLock(User $subject, $result, $userIds, $exceptId, $lifetime)
    {
        $this->recorder->adminUserLockState(array_diff((array) $userIds, [(int) $exceptId]));
        return $result;
    }

    public function afterUnlock(User $subject, $result, $userIds)
    {
        $this->recorder->adminUserLockState((array) $userIds);
        return $result;
    }

    public function afterUpdateFailure(User $subject, $result, $user, $setLockExpires = false, $setFirstFailure = false)
    {
        if ($setLockExpires !== false && $user instanceof AbstractModel && $user->getId()) {
            $this->recorder->adminUserLockState([(int) $user->getId()]);
        }
        return $result;
    }
}
