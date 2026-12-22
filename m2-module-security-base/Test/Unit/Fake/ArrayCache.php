<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Fake;

use Magento\Framework\App\CacheInterface;

class ArrayCache implements CacheInterface
{
    public array $data = [];

    public function getFrontend()
    {
        return null;
    }

    public function load($identifier)
    {
        return $this->data[$identifier] ?? false;
    }

    public function save($data, $identifier, $tags = [], $lifeTime = null)
    {
        $this->data[$identifier] = (string) $data;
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
