<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Alert;

class ChannelPool
{
    /** @var array<string, ChannelInterface> */
    private array $channels = [];

    /**
     * @param ChannelInterface[] $channels
     */
    public function __construct(array $channels = [])
    {
        foreach ($channels as $channel) {
            $this->channels[$channel->getCode()] = $channel;
        }
    }

    /**
     * @return array<string, ChannelInterface>
     */
    public function all(): array
    {
        return $this->channels;
    }

    public function get(string $code): ?ChannelInterface
    {
        return $this->channels[$code] ?? null;
    }
}
