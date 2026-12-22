<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Model\Config\Backend;

use Magento\Framework\App\Cache\TypeListInterface;
use Magento\Framework\App\Config\ScopeConfigInterface;
use Magento\Framework\App\Config\Value;
use Magento\Framework\Data\Collection\AbstractDb;
use Magento\Framework\Exception\LocalizedException;
use Magento\Framework\Model\Context;
use Magento\Framework\Model\ResourceModel\AbstractResource;
use Magento\Framework\Registry;
use SamJUK\SecurityAccount\Model\Config;
use SamJUK\SecurityBase\Model\IpAddress;
use SamJUK\SecurityBase\Service\ClientIp;
use SamJUK\SecurityAccount\Service\AdminIpAllowlist;

/**
 * Canonicalises the list and refuses a save from the admin that would lock out the admin
 * saving it, unless "save anyway" is ticked. CLI saves (config:set) skip the guard: that is
 * the recovery path.
 */
class AdminIpList extends Value
{
    public function __construct(
        Context $context,
        Registry $registry,
        ScopeConfigInterface $config,
        TypeListInterface $cacheTypeList,
        private readonly ClientIp $clientIp,
        private readonly AdminIpAllowlist $allowlist,
        ?AbstractResource $resource = null,
        ?AbstractDb $resourceCollection = null,
        array $data = []
    ) {
        parent::__construct($context, $registry, $config, $cacheTypeList, $resource, $resourceCollection, $data);
    }

    public function beforeSave()
    {
        $entries = [];
        $invalid = [];
        foreach (preg_split('/[\s,]+/', (string) $this->getValue(), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $item) {
            $canonical = IpAddress::canonicaliseCidr($item);
            if ($canonical === null) {
                $invalid[] = $item;
            } else {
                $entries[$canonical] = $canonical;
            }
        }
        if ($invalid !== []) {
            throw new LocalizedException(
                __('Admin IP allowlist: not an IP address or CIDR range: %1', implode(', ', array_slice($invalid, 0, 5)))
            );
        }
        $this->setValue(implode("\n", $entries));

        $mode = (string) ($this->getFieldsetDataValue('mode')
            ?? $this->_config->getValue('samjuk_security_account/admin_allowlist/mode'));
        if (PHP_SAPI !== 'cli' && !$this->getFieldsetDataValue('force')) {
            $ip = $this->clientIp->get();
            if ($mode === Config::MODE_BLOCK && $this->allowlist->wouldDeny($mode, $ip, array_values($entries))) {
                throw new LocalizedException(__(
                    'Your IP address %1 is not in the admin IP allowlist, so this would lock you out of the admin. '
                    . 'Add it, or set "Save even if it locks me out" to Yes.',
                    $ip
                ));
            }
        }

        return parent::beforeSave();
    }
}
