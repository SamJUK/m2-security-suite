<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Model\ResourceModel;

use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Model\AbstractModel;
use Magento\Framework\Model\ResourceModel\Db\AbstractDb;
use Magento\Framework\Model\ResourceModel\Db\Context;
use SamJUK\SecurityWebapi\Service\IntegrationIpRules;
use SamJUK\SecurityWebapi\Service\IpCidr;

class IntegrationAllowedIp extends AbstractDb
{
    public const TABLE = 'samjuk_security_api_allowed_ips';

    public function __construct(
        Context $context,
        private readonly IpCidr $ipCidr,
        private readonly IntegrationIpRules $rules,
        ?string $connectionName = null
    ) {
        parent::__construct($context, $connectionName);
    }

    protected function _construct(): void
    {
        $this->_init(self::TABLE, 'rule_id');
    }

    protected function _beforeSave(AbstractModel $object)
    {
        $cidr = $this->ipCidr->normaliseCidr((string) $object->getData('ip_cidr'));
        if ($cidr === null) {
            throw new LocalizedException(
                __('"%1" is not a valid IP address or CIDR range.', (string) $object->getData('ip_cidr'))
            );
        }
        $object->setData('ip_cidr', $cidr);

        $integrationId = $object->getData('integration_id');
        $object->setData('integration_id', $integrationId === null || $integrationId === '' ? null : (int) $integrationId);

        return parent::_beforeSave($object);
    }

    protected function _afterSave(AbstractModel $object)
    {
        $this->rules->invalidate();
        return parent::_afterSave($object);
    }

    protected function _afterDelete(AbstractModel $object)
    {
        $this->rules->invalidate();
        return parent::_afterDelete($object);
    }
}
