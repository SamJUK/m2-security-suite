<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model;

class Text
{
    /**
     * Clips to a column length in characters (the tables are utf8mb4), ending in the ellipsis.
     */
    public static function fit(string $value, int $length, string $ellipsis = '…'): string
    {
        if (mb_strlen($value) <= $length) {
            return $value;
        }
        return mb_substr($value, 0, max(0, $length - mb_strlen($ellipsis))) . $ellipsis;
    }

    public static function fitNullable(?string $value, int $length, string $ellipsis = '…'): ?string
    {
        return $value === null ? null : self::fit($value, $length, $ellipsis);
    }
}
