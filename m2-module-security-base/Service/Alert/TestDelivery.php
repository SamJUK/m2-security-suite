<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Alert;

use SamJUK\SecurityBase\Model\Severity;

class TestDelivery
{
    public const CHANNELS = ['email', 'slack', 'webhook'];

    public function __construct(private readonly ChannelPool $pool)
    {
    }

    public function send(string $code): bool
    {
        if (!in_array($code, self::CHANNELS, true)) {
            return false;
        }
        $channel = $this->pool->get($code);
        if (!$channel?->isEnabled() || !$channel->isConfigured()) {
            return false;
        }

        $event = EventSnapshot::synthetic('alert.test', Severity::INFO, 'Security Suite test alert from Admin');
        $channel->send($channel->buildPayload($event));
        return true;
    }
}
