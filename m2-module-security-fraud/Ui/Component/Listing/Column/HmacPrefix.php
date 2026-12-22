<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Ui\Component\Listing\Column;

use Magento\Ui\Component\Listing\Columns\Column;

class HmacPrefix extends Column
{
    public function prepareDataSource(array $dataSource): array
    {
        foreach ($dataSource['data']['items'] ?? [] as $index => $item) {
            $dataSource['data']['items'][$index]['value_hmac'] = substr((string) ($item['value_hmac'] ?? ''), 0, 12);
        }
        return $dataSource;
    }
}
