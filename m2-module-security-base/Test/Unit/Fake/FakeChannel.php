<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Fake;

use SamJUK\SecurityBase\Service\Alert\ChannelInterface;

class FakeChannel implements ChannelInterface
{
    public array $sent = [];
    public ?\Throwable $failWith = null;

    public function __construct(
        private readonly string $code = 'fake',
        private readonly string $threshold = 'INFO',
        public bool $enabled = true,
        private readonly bool $sync = true
    ) {
    }

    public function getCode(): string
    {
        return $this->code;
    }

    public function isEnabled(): bool
    {
        return $this->enabled;
    }

    public function isConfigured(): bool
    {
        return true;
    }

    public function getSeverityThreshold(): string
    {
        return $this->threshold;
    }

    public function supportsSyncDelivery(): bool
    {
        return $this->sync;
    }

    public function buildPayload(array $event): array
    {
        return ['event_type' => $event['event_type'], 'severity' => $event['severity'], 'message' => $event['message']];
    }

    public function send(array $payload): void
    {
        if ($this->failWith) {
            throw $this->failWith;
        }
        $this->sent[] = $payload;
    }
}
