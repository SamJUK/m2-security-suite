<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model;

class CustomerEmail
{
    private const GMAIL_DOMAINS = ['gmail.com', 'googlemail.com'];
    private const MAX_LENGTH = 320;

    public static function normalise(mixed $email): string
    {
        $value = is_scalar($email) ? strtolower(trim((string) $email)) : '';
        $value = mb_substr($value, 0, self::MAX_LENGTH);
        if (substr_count($value, '@') !== 1) {
            return $value;
        }

        [$local, $domain] = explode('@', $value);
        $local = explode('+', $local, 2)[0];
        if (in_array($domain, self::GMAIL_DOMAINS, true)) {
            $local = str_replace('.', '', $local);
            $domain = self::GMAIL_DOMAINS[0];
        }

        return $local . '@' . $domain;
    }

    public static function domain(mixed $email): ?string
    {
        if (!is_scalar($email)) {
            return null;
        }
        $at = strrpos((string) $email, '@');
        $domain = $at === false ? '' : strtolower(trim(substr((string) $email, $at + 1)));
        return $domain === '' ? null : mb_substr($domain, 0, 255);
    }
}
