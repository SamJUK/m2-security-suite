<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Model\Inspector;

use SamJUK\SecurityWebapi\Model\Config;

/**
 * \x5c is a literal backslash. JSON-decoded values carry one, GraphQL string literals carry two,
 * and a single backslash before n/r/t in GraphQL text is an escape sequence, not a separator.
 */
class RuleSet
{
    private const SEP = '(?:\x5c\x5c|\x5c(?![nrt]))';
    private const SEGMENT = '[A-Za-z_]\w*+';
    private const VENDOR_ROOTS = 'magento|laminas|zend|monolog|guzzlehttp|aws|symfony|psr|composer|league'
        . '|doctrine|phpseclib|colinmollenhour';

    private const PATTERNS = [
        Rule::SERIALIZED_OBJECT => '~(?<![A-Za-z0-9_])(?:[OC]:\+?\d+:\x5c{0,2}"|a:\+?\d+:\{|__PHP_Incomplete_Class)~',
        Rule::TEMPLATE_DIRECTIVE => '~\{\{\s*(?:var|block|config|template|depend|if|for|trans|widget|css|inlinecss'
            . '|customvar|protocol|store|view|media|layout|skin|env|filter)\b~i',
        Rule::XML_ENTITY => '~(?i:<!DOCTYPE|<!ENTITY)|\b(?:SYSTEM|PUBLIC)\s+\x5c{0,2}["\']~',
        Rule::PHP_CODE => '~<\?php|<\?=|#!\s*/usr/bin/env\s+php|__HALT_COMPILER\s*\(~i',
    ];

    public const BINARY_PHP_PATTERN = '~<\?php|__HALT_COMPILER\s*\(|<\?=\s*[$@(`]~i';

    /** @var array<string, Rule> */
    private array $rules = [];

    /** @var array<string, true> */
    private array $suspiciousKeys = [];

    /** @var string[] */
    private array $pathPatterns = [];

    /** @var string[] */
    private array $invalidPathPatterns = [];

    /**
     * @param array<string, string> $modes rule code => off|log|block
     * @param string[] $suspiciousKeys
     * @param string[] $pathAllowlist regular expressions without delimiters
     */
    public function __construct(
        array $modes,
        array $suspiciousKeys,
        private readonly int $maxDepth,
        private readonly int $maxAnonymousBodyBytes,
        array $pathAllowlist = []
    ) {
        $patterns = self::PATTERNS + [Rule::PHP_CLASS_REFERENCE => self::classReferencePattern()];
        foreach (Rule::ALL as $code) {
            $mode = $modes[$code] ?? Config::MODE_LOG;
            if ($mode === Config::MODE_OFF) {
                continue;
            }
            $this->rules[$code] = new Rule($code, $mode, $patterns[$code] ?? null);
        }

        foreach ($suspiciousKeys as $key) {
            $this->suspiciousKeys[strtolower($key)] = true;
        }

        foreach ($pathAllowlist as $expression) {
            $pattern = '~' . str_replace('~', '\~', $expression) . '~';
            if (@preg_match($pattern, '') === false) {
                $this->invalidPathPatterns[] = $expression;
                continue;
            }
            $this->pathPatterns[] = $pattern;
        }
    }

    public static function classReferencePattern(): string
    {
        $sep = self::SEP;
        $seg = self::SEGMENT;
        return '~(?<![\w:\x5c])(?:'
            . "{$sep}{$seg}(?:{$sep}{$seg})+"
            . "|{$seg}(?:{$sep}{$seg}){2,}"
            . '|(?i:' . self::VENDOR_ROOTS . "){$sep}{$seg}"
            . ')~';
    }

    public function get(string $code): ?Rule
    {
        return $this->rules[$code] ?? null;
    }

    /**
     * @return Rule[]
     */
    public function patternRules(): array
    {
        return array_filter($this->rules, static fn (Rule $rule): bool => $rule->pattern !== null);
    }

    public function isEmpty(): bool
    {
        return $this->rules === [];
    }

    public function isSuspiciousKey(string $key): bool
    {
        return isset($this->suspiciousKeys[strtolower($key)]);
    }

    public function getMaxDepth(): int
    {
        return $this->maxDepth;
    }

    public function getMaxAnonymousBodyBytes(): int
    {
        return $this->maxAnonymousBodyBytes;
    }

    public function isPathAllowlisted(string $path): bool
    {
        foreach ($this->pathPatterns as $pattern) {
            if (preg_match($pattern, $path) === 1) {
                return true;
            }
        }
        return false;
    }

    /**
     * @return string[]
     */
    public function getInvalidPathPatterns(): array
    {
        return $this->invalidPathPatterns;
    }
}
