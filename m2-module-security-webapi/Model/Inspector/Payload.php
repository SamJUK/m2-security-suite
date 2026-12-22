<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Model\Inspector;

/**
 * Flattened view of a request: every key and string value from the body, query string and
 * selected headers, decoded once, joined into one corpus so each rule runs a single regex.
 */
class Payload
{
    private const BASE64_KEY = 'base64_encoded_data';
    private const BASE64_MIN_LENGTH = 1024;
    private const JSON_IN_QUERY_MAX = 65536;
    private const SENSITIVE_KEY = '/password|passwd|token|secret|cvv|cc_number|key/i';

    /** @var array<int, array{string, string}> [key, value] */
    private array $segments = [];

    /** @var int[] corpus offset of each segment */
    private array $offsets = [];

    private int $length = 0;

    /** @var string[] */
    private array $corpusParts = [];

    /** @var array<int, array{string, string}> [key path, key] */
    private array $keys = [];

    /** @var array<int, array{string, string}> [key, encoded] */
    private array $base64 = [];

    private int $depth = 0;

    /**
     * @param array<string, string> $headers
     */
    public static function fromRequest(string $body, string $contentType, string $queryString, array $headers): self
    {
        $payload = new self();
        $payload->addBody($body, $contentType);

        if ($queryString !== '') {
            parse_str($queryString, $query);
            $payload->walk($query, 'query', 1, true);
        }

        foreach ($headers as $name => $value) {
            if ($value !== '') {
                $payload->addValue($name, $value);
            }
        }

        return $payload;
    }

    public function corpus(): string
    {
        return implode("\n", $this->corpusParts);
    }

    /**
     * @return array<int, array{string, string}>
     */
    public function keys(): array
    {
        return $this->keys;
    }

    /**
     * @return array<int, array{string, string}>
     */
    public function base64Values(): array
    {
        return $this->base64;
    }

    public function depth(): int
    {
        return $this->depth;
    }

    public function snippetAt(int $offset, int $matchLength): string
    {
        $index = $this->segmentAt($offset);
        if ($index === null) {
            return '';
        }
        [$key, $value] = $this->segments[$index];
        $position = $offset - $this->offsets[$index];

        return self::snippet($key, $value, $position, $matchLength);
    }

    public static function snippet(string $key, string $value, int $position, int $matchLength): string
    {
        if ($key !== '' && preg_match(self::SENSITIVE_KEY, $key) === 1) {
            return self::clean($key . ': ***');
        }
        $start = max(0, $position - max(0, (int) ((200 - $matchLength) / 2)));
        $text = substr($value, $start, 200);
        $text = preg_replace(
            '/((?:password|passwd|token|secret|cvv|cc_number|key)\w*\x5c?["\']?\s*[:=]\s*\x5c?["\']?)[^"\'&\s,}\x5c]+/i',
            '$1***',
            $text
        ) ?? $text;

        return self::clean(($key !== '' ? $key . ': ' : '') . $text);
    }

    private static function clean(string $text): string
    {
        return substr(preg_replace('/[^\x20-\x7E]/', '?', $text) ?? '', 0, 240);
    }

    private function addBody(string $body, string $contentType): void
    {
        if ($body === '') {
            return;
        }

        $trimmed = ltrim($body);
        $looksJson = $trimmed !== '' && ($trimmed[0] === '{' || $trimmed[0] === '[');
        if ($looksJson || stripos($contentType, 'json') !== false) {
            $decoded = json_decode($body, true);
            if (is_array($decoded)) {
                $this->walk($decoded, '', 1, false);
                return;
            }
            if (json_last_error() === JSON_ERROR_DEPTH) {
                $this->depth = PHP_INT_MAX;
            }
        } elseif (stripos($contentType, 'x-www-form-urlencoded') !== false) {
            parse_str($body, $form);
            $this->walk($form, '', 1, false);
            return;
        }

        $this->addValue('', $body);
    }

    private function walk(array $node, string $path, int $depth, bool $decodeJsonStrings): void
    {
        $this->depth = max($this->depth, $depth);

        foreach ($node as $key => $value) {
            $key = (string) $key;
            $keyPath = $path === '' ? $key : $path . '.' . $key;
            if (!ctype_digit($key)) {
                $this->keys[] = [$keyPath, (string) preg_replace('/\[.*$/s', '', $key)];
            }

            if (is_array($value)) {
                $this->walk($value, $keyPath, $depth + 1, $decodeJsonStrings);
                continue;
            }
            if (!is_string($value)) {
                continue;
            }

            $this->addValue($key, $value);

            if ($decodeJsonStrings && strlen($value) < self::JSON_IN_QUERY_MAX
                && ($value[0] ?? '') === '{'
            ) {
                $nested = json_decode($value, true);
                if (is_array($nested)) {
                    $this->walk($nested, $keyPath, $depth + 1, false);
                }
            }

            if (strtolower($key) === self::BASE64_KEY
                || (strlen($value) >= self::BASE64_MIN_LENGTH
                    && preg_match('~\A[A-Za-z0-9+/\r\n]++={0,2}\z~', $value) === 1)
            ) {
                $this->base64[] = [$key, $value];
            }
        }
    }

    private function addValue(string $key, string $value): void
    {
        $this->segments[] = [$key, $value];
        $this->offsets[] = $this->length;
        $this->corpusParts[] = $value;
        $this->length += strlen($value) + 1;
    }

    private function segmentAt(int $offset): ?int
    {
        $low = 0;
        $high = count($this->offsets) - 1;
        $found = null;
        while ($low <= $high) {
            $mid = intdiv($low + $high, 2);
            if ($this->offsets[$mid] <= $offset) {
                $found = $mid;
                $low = $mid + 1;
            } else {
                $high = $mid - 1;
            }
        }
        return $found;
    }
}
