<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Model;

/**
 * Severity levels for security events
 */
class Severity
{
    public const CRITICAL = 'CRITICAL';
    public const HIGH = 'HIGH';
    public const MEDIUM = 'MEDIUM';
    public const LOW = 'LOW';
    public const INFO = 'INFO';

    private const COLOURS = [
        self::CRITICAL => '#dc3545',
        self::HIGH => '#fd7e14',
        self::MEDIUM => '#ffc107',
        self::LOW => '#17a2b8',
        self::INFO => '#6c757d',
    ];

    /**
     * Get all severity levels in order of importance
     *
     * @return array
     */
    public static function getAll(): array
    {
        return [
            self::CRITICAL,
            self::HIGH,
            self::MEDIUM,
            self::LOW,
            self::INFO,
        ];
    }

    /**
     * Get severity level weight (higher = more severe)
     *
     * @param string $severity
     * @return int
     */
    public static function getWeight(string $severity): int
    {
        return match ($severity) {
            self::CRITICAL => 5,
            self::HIGH => 4,
            self::MEDIUM => 3,
            self::LOW => 2,
            self::INFO => 1,
            default => 0,
        };
    }

    /**
     * Check if severity is valid
     *
     * @param string $severity
     * @return bool
     */
    public static function isValid(string $severity): bool
    {
        return in_array($severity, self::getAll(), true);
    }

    public static function getColour(string $severity): string
    {
        return self::COLOURS[$severity] ?? self::COLOURS[self::INFO];
    }
}
