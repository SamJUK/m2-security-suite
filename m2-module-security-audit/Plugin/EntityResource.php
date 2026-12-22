<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Plugin;

use Magento\Email\Model\ResourceModel\Template as EmailTemplate;
use Magento\Framework\Model\AbstractModel;
use Magento\Framework\Model\ResourceModel\Db\AbstractDb;
use Magento\Integration\Model\ResourceModel\Integration;
use Magento\Integration\Model\ResourceModel\Oauth\Consumer;
use Magento\Integration\Model\ResourceModel\Oauth\Token;
use Magento\TwoFactorAuth\Model\ResourceModel\UserConfig;
use Magento\Widget\Model\ResourceModel\Layout\Link as LayoutLink;
use Magento\Widget\Model\ResourceModel\Layout\Update as LayoutUpdate;
use SamJUK\SecurityAudit\Provider\EmailTemplateProvider;
use SamJUK\SecurityAudit\Provider\LayoutUpdateProvider;
use SamJUK\SecurityAudit\Service\ChangeRecorder;

/**
 * Integration, OAuth consumer/token, 2FA user config, email template, layout update and layout
 * link models have no event prefix, so AbstractDb::save()/delete() on their resources is the hook.
 */
class EntityResource
{
    public function __construct(
        private readonly ChangeRecorder $recorder
    ) {
    }

    public function beforeSave(AbstractDb $subject, AbstractModel $object): void
    {
        if ($object->getId()) {
            $this->record($subject, ChangeRecorder::BEFORE, $object, false);
        }
    }

    public function afterSave(AbstractDb $subject, $result, AbstractModel $object)
    {
        $this->record($subject, ChangeRecorder::AFTER, $object, false);
        return $result;
    }

    public function beforeDelete(AbstractDb $subject, AbstractModel $object): void
    {
        $this->record($subject, ChangeRecorder::BEFORE, $object, true);
    }

    public function afterDelete(AbstractDb $subject, $result, AbstractModel $object)
    {
        $this->record($subject, ChangeRecorder::AFTER, $object, true);
        return $result;
    }

    public function afterDeleteExpiredTokens(Token $subject, $result)
    {
        $this->recorder->tokensPurged();
        return $result;
    }

    public function afterCleanOldAuthorizedTokensExcept(Token $subject, $result)
    {
        $this->recorder->tokensPurged();
        return $result;
    }

    private function record(AbstractDb $subject, string $phase, AbstractModel $object, bool $deleted): void
    {
        $id = (int) $object->getId();
        if ($subject instanceof UserConfig) {
            if ($object->getData('user_id')) {
                $this->recorder->tfa($phase, (int) $object->getData('user_id'));
            }
            return;
        }
        if ($subject instanceof LayoutLink) {
            if ($object->getData('layout_update_id')) {
                $this->recorder->entity($phase, LayoutUpdateProvider::TYPE, (int) $object->getData('layout_update_id'));
            }
            return;
        }
        if (!$id) {
            return;
        }
        if ($subject instanceof Integration) {
            $this->recorder->integration($phase, $id);
        } elseif ($subject instanceof Consumer) {
            $this->recorder->consumer($phase, $id, $deleted);
        } elseif ($subject instanceof Token) {
            $this->recorder->token($phase, $id, (int) $object->getData('consumer_id') ?: null);
        } elseif ($subject instanceof EmailTemplate) {
            $this->recorder->entity($phase, EmailTemplateProvider::TYPE, $id);
        } elseif ($subject instanceof LayoutUpdate) {
            $this->recorder->entity($phase, LayoutUpdateProvider::TYPE, $id);
        }
    }
}
