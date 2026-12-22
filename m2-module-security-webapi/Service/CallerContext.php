<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Service;

use Magento\Authorization\Model\UserContextInterface;

class CallerContext
{
    private const LABELS = [
        UserContextInterface::USER_TYPE_INTEGRATION => 'integration',
        UserContextInterface::USER_TYPE_ADMIN => 'admin',
        UserContextInterface::USER_TYPE_CUSTOMER => 'customer',
        UserContextInterface::USER_TYPE_GUEST => 'guest',
    ];

    public function __construct(
        private readonly UserContextInterface $userContext
    ) {
    }

    public function userType(): ?int
    {
        try {
            $type = $this->userContext->getUserType();
        } catch (\Throwable) {
            return null;
        }
        return $type === null ? null : (int) $type;
    }

    public function userId(): ?int
    {
        try {
            $id = $this->userContext->getUserId();
        } catch (\Throwable) {
            return null;
        }
        return $id === null ? null : (int) $id;
    }

    public static function label(?int $userType): string
    {
        return self::LABELS[$userType] ?? 'guest';
    }

    public static function isTrusted(?int $userType): bool
    {
        return $userType === UserContextInterface::USER_TYPE_ADMIN
            || $userType === UserContextInterface::USER_TYPE_INTEGRATION;
    }
}
