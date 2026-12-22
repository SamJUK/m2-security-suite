<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Service;

/**
 * Canonical forms hashed for manual signatures. The admin form, the order flag and checkout
 * all go through here, so a value flagged from an order matches the same person at checkout.
 */
class SignatureValues
{
    public const EMAIL_DOMAIN = 'email_domain';
    public const ADDRESS = 'address_hash';
    public const PHONE = 'phone_hash';
    public const NAME_ADDRESS = 'name_address_hash';

    public const TYPES = [self::EMAIL_DOMAIN, self::ADDRESS, self::PHONE, self::NAME_ADDRESS];

    public function __construct(
        private readonly Identity $identity
    ) {
    }

    public function hmac(string $type, string $canonical): string
    {
        return $this->identity->hmac('sig:' . $type . ':' . $canonical);
    }

    /**
     * Canonical values for every type an address can produce, keyed by type. Missing parts
     * leave that type out rather than hashing an empty string.
     *
     * @param array{email?: ?string, firstname?: ?string, lastname?: ?string, street?: string|array|null, postcode?: ?string, country_id?: ?string, telephone?: ?string} $address
     * @return array<string, string>
     */
    public static function fromAddress(array $address): array
    {
        $street = $address['street'] ?? '';
        $street = is_array($street) ? implode(' ', $street) : (string) $street;
        $values = [
            self::EMAIL_DOMAIN => self::emailDomain($address['email'] ?? ''),
            self::ADDRESS => self::address($street, (string) ($address['postcode'] ?? ''), (string) ($address['country_id'] ?? '')),
            self::PHONE => self::phone((string) ($address['telephone'] ?? '')),
        ];
        $name = trim(($address['firstname'] ?? '') . ' ' . ($address['lastname'] ?? ''));
        $values[self::NAME_ADDRESS] = $values[self::ADDRESS] === '' ? '' : self::nameAddress($name, $values[self::ADDRESS]);

        return array_filter($values, fn (string $value): bool => $value !== '');
    }

    /**
     * Manual entry. Address types take "street | postcode | country", name and address
     * "name | street | postcode | country".
     */
    public static function fromInput(string $type, string $input): string
    {
        $parts = array_map('trim', explode('|', $input));
        return match ($type) {
            self::EMAIL_DOMAIN => self::emailDomain('@' . ltrim(trim($input), '@')),
            self::PHONE => self::phone($input),
            self::ADDRESS => count($parts) === 3 ? self::address(...$parts) : '',
            self::NAME_ADDRESS => count($parts) === 4 && ($address = self::address($parts[1], $parts[2], $parts[3])) !== ''
                ? self::nameAddress($parts[0], $address)
                : '',
            default => '',
        };
    }

    public static function emailDomain(?string $email): string
    {
        return (string) Identity::emailDomain((string) $email);
    }

    public static function address(string $street, string $postcode, string $country): string
    {
        $street = self::collapse($street);
        $postcode = strtolower((string) preg_replace('/\s+/u', '', $postcode));
        $country = strtolower(trim($country));
        return $street === '' || $postcode === '' || $country === '' ? '' : $street . '|' . $postcode . '|' . $country;
    }

    public static function phone(string $phone): string
    {
        return (string) preg_replace('/\D+/', '', $phone);
    }

    public static function nameAddress(string $name, string $canonicalAddress): string
    {
        $name = self::collapse($name);
        return $name === '' ? '' : $name . '|' . $canonicalAddress;
    }

    private static function collapse(string $value): string
    {
        return mb_strtolower(trim((string) preg_replace('/\s+/u', ' ', $value)));
    }
}
