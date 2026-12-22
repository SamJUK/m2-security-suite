<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Test\Unit\Fake;

use SamJUK\SecurityCsp\Model\ResourceModel\Origin;

class InMemoryOrigin extends Origin
{
    /** @var array<string, array> */
    public array $rows = [];
    public array $samples = [];

    public function __construct()
    {
    }

    public function findByKey(string $originKey): ?array
    {
        return $this->rows[$originKey] ?? null;
    }

    public function insertOrigin(array $origin): ?int
    {
        $id = count($this->rows) + 1;
        $this->rows[$origin['origin_key']] = [
            'origin_id' => $id,
            'report_count' => 1,
            'severity' => $origin['severity'],
            'last_seen' => gmdate('Y-m-d H:i:s'),
        ];
        return $id;
    }

    public function touch(int $originId, array $origin, bool $rearm): void
    {
        $this->rows[$origin['origin_key']]['report_count']++;
        $this->rows[$origin['origin_key']]['last_seen'] = gmdate('Y-m-d H:i:s');
    }

    public function markAlerted(int $originId, array $origin): void
    {
        $this->rows[$origin['origin_key']]['severity'] = $origin['severity'];
    }

    public function addSample(int $originId, array $origin): void
    {
        $this->samples[] = $originId;
    }
}
