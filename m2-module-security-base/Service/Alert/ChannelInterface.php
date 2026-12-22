<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Alert;

interface ChannelInterface
{
    public function getCode(): string;

    public function isEnabled(): bool;

    /**
     * Destination configured (URL, recipient), regardless of the enabled flag.
     */
    public function isConfigured(): bool;

    public function getSeverityThreshold(): string;

    /**
     * Whether a CRITICAL alert may be delivered inline with the short HTTP timeouts.
     */
    public function supportsSyncDelivery(): bool;

    /**
     * @param array $event see EventSnapshot::fromEvent()
     */
    public function buildPayload(array $event): array;

    /**
     * @throws \Throwable on any delivery failure, including a non-2xx response
     */
    public function send(array $payload): void;
}
