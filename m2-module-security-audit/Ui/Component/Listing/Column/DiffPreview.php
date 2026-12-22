<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Ui\Component\Listing\Column;

use Magento\Ui\Component\Listing\Columns\Column;
use SamJUK\SecurityAudit\Service\Canonical;

class DiffPreview extends Column
{
    private const MAX_LENGTH = 160;

    public function prepareDataSource(array $dataSource): array
    {
        $name = $this->getData('name');
        foreach ($dataSource['data']['items'] ?? [] as $index => $item) {
            $diff = Canonical::decode($item[$name] ?? null) ?? [];
            $preview = implode(', ', array_keys($diff));
            $dataSource['data']['items'][$index][$name] = mb_strlen($preview) > self::MAX_LENGTH
                ? mb_substr($preview, 0, self::MAX_LENGTH) . '...'
                : $preview;
        }
        return $dataSource;
    }
}
