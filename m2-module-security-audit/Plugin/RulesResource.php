<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Plugin;

use Magento\Authorization\Model\ResourceModel\Rules;
use Magento\Authorization\Model\Rules as RulesModel;
use SamJUK\SecurityAudit\Service\ChangeRecorder;

/**
 * saveRel() replaces a role's authorization_rule rows by direct delete and insert, after the
 * role model has saved, so it needs its own hook.
 */
class RulesResource
{
    public function __construct(
        private readonly ChangeRecorder $recorder
    ) {
    }

    public function beforeSaveRel(Rules $subject, RulesModel $rule): void
    {
        if ($rule->getRoleId()) {
            $this->recorder->rules(ChangeRecorder::BEFORE, (int) $rule->getRoleId());
        }
    }

    public function afterSaveRel(Rules $subject, $result, RulesModel $rule)
    {
        if ($rule->getRoleId()) {
            $this->recorder->rules(ChangeRecorder::AFTER, (int) $rule->getRoleId());
        }
        return $result;
    }
}
