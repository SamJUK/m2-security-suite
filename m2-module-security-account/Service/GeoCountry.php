<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Service;

use SamJUK\SecurityAccount\Model\Config;

/**
 * Optional, local only: a MaxMind Country database read with maxmind-db/reader. Null when the
 * path is empty, unreadable or the reader library is not installed.
 */
class GeoCountry
{
    private ?object $reader = null;
    private bool $unavailable = false;

    public function __construct(
        private readonly Config $config
    ) {
    }

    public function isEnabled(): bool
    {
        return $this->reader() !== null;
    }

    public function country(string $ip): ?string
    {
        $record = $this->reader()?->get($ip);
        $code = $record['country']['iso_code'] ?? $record['registered_country']['iso_code'] ?? null;
        return is_string($code) ? $code : null;
    }

    private function reader(): ?object
    {
        if ($this->reader !== null || $this->unavailable) {
            return $this->reader;
        }

        $path = $this->config->getGeoIpDatabase();
        $class = 'MaxMind\\Db\\Reader';
        if ($path === '' || !is_readable($path) || !class_exists($class)) {
            $this->unavailable = true;
            return null;
        }

        return $this->reader = new $class($path);
    }
}
