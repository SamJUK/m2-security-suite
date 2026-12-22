<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model\System;

use Magento\Framework\Notification\MessageInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Service\SelfWatch\Heartbeat;

class CronStaleMessage implements MessageInterface
{
    public function __construct(
        private readonly Heartbeat $heartbeat,
        private readonly Config $config
    ) {
    }

    public function getIdentity(): string
    {
        return 'samjuk_security_cron_stale';
    }

    public function isDisplayed(): bool
    {
        try {
            return $this->config->isEnabled() && $this->heartbeat->isStale();
        } catch (\Throwable) {
            return false;
        }
    }

    public function getText(): string
    {
        $last = $this->heartbeat->lastRun();
        return (string) ($last
            ? __('Security suite cron has not run since %1 UTC. Alerts are not being delivered.', gmdate('Y-m-d H:i', $last))
            : __('Security suite cron has never run. Alerts are not being delivered until Magento cron is set up.'));
    }

    public function getSeverity(): int
    {
        return self::SEVERITY_MAJOR;
    }
}
