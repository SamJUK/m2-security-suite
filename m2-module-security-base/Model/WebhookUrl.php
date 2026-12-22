<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model;

class WebhookUrl
{
    public const PATHS = [Config::XML_PATH_SLACK_WEBHOOK_URL, Config::XML_PATH_WEBHOOK_URL];

    public static function isPlain(string $value): bool
    {
        return (bool) preg_match('#^https?://#i', trim($value));
    }
}
