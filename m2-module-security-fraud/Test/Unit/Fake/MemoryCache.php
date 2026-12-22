<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Test\Unit\Fake;

use Magento\Framework\App\CacheInterface;

class MemoryCache implements CacheInterface
{
    public array $data = [];
    public int $now = 0;
    private array $expiry = [];

    public function getFrontend()
    {
        return null;
    }

    public function load($identifier)
    {
        if (isset($this->expiry[$identifier]) && $this->expiry[$identifier] <= $this->now) {
            return false;
        }
        return $this->data[$identifier] ?? false;
    }

    public function save($data, $identifier, $tags = [], $lifeTime = null)
    {
        $this->data[$identifier] = $data;
        $this->expiry[$identifier] = $lifeTime === null ? null : $this->now + $lifeTime;
        return true;
    }

    public function remove($identifier)
    {
        unset($this->data[$identifier]);
        return true;
    }

    public function clean($tags = [])
    {
        $this->data = [];
        return true;
    }
}
