<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Service;

use SamJUK\SecurityAccount\Model\Config;
use SamJUK\SecurityBase\Service\BlocklistService;

class Responder
{
    public function __construct(
        private readonly BlocklistService $blocklist,
        private readonly Config $config
    ) {
    }

    /**
     * False when base refused (allowlisted, reserved, trusted proxy) or the address is invalid.
     */
    public function blockIp(string $ip, string $reason): bool
    {
        $expires = gmdate('Y-m-d H:i:s', time() + $this->config->getBlockTtl());
        return $this->blocklist->blockIp($ip, $reason, EventLogger::MODULE, $expires) !== false;
    }
}
