<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Service;

use Psr\Log\LoggerInterface;

/**
 * Detection must never break a login. Any fault is logged once per request and swallowed.
 */
class Guard
{
    private bool $logged = false;

    public function __construct(
        private readonly LoggerInterface $logger
    ) {
    }

    public function run(callable $callback, string $what, mixed $fallback = null): mixed
    {
        try {
            return $callback();
        } catch (\Throwable $e) {
            if (!$this->logged) {
                $this->logged = true;
                $this->logger->error(sprintf('[SecurityAccount] %s failed: %s', $what, $e->getMessage()));
            }
            return $fallback;
        }
    }
}
