<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Model\Inspector;

class RequestInspector
{
    public const MAX_SCAN_BYTES = 2097152;

    /**
     * @return Finding[]
     */
    public function inspect(InspectionRequest $request, RuleSet $rules): array
    {
        $findings = [];
        $size = strlen($request->body);

        $oversized = $rules->get(Rule::OVERSIZED_ANONYMOUS_BODY);
        if ($oversized && $request->anonymous && $size > $rules->getMaxAnonymousBodyBytes()) {
            $findings[$oversized->code] = new Finding(
                $oversized->code,
                $oversized->mode,
                sprintf('body %d bytes, limit %d', $size, $rules->getMaxAnonymousBodyBytes())
            );
        }

        if ($size > self::MAX_SCAN_BYTES) {
            return array_values($findings);
        }

        $payload = Payload::fromRequest($request->body, $request->contentType, $request->queryString, $request->headers);
        $corpus = $payload->corpus();

        foreach ($rules->patternRules() as $rule) {
            if (preg_match($rule->pattern, $corpus, $match, PREG_OFFSET_CAPTURE) === 1) {
                $findings[$rule->code] = new Finding(
                    $rule->code,
                    $rule->mode,
                    $payload->snippetAt($match[0][1], strlen($match[0][0]))
                );
            }
        }

        $phpCode = $rules->get(Rule::PHP_CODE);
        if ($phpCode && !isset($findings[$phpCode->code])) {
            $finding = $this->scanBase64($payload, $phpCode);
            if ($finding) {
                $findings[$phpCode->code] = $finding;
            }
        }

        $keysRule = $rules->get(Rule::SUSPICIOUS_KEYS);
        if ($keysRule && $request->anonymous) {
            $finding = $this->scanKeys($payload, $keysRule, $rules);
            if ($finding) {
                $findings[$keysRule->code] = $finding;
            }
        }

        return array_values($findings);
    }

    private function scanBase64(Payload $payload, Rule $rule): ?Finding
    {
        foreach ($payload->base64Values() as [$key, $encoded]) {
            $decoded = base64_decode((string) preg_replace('/\s+/', '', $encoded), true);
            if (!is_string($decoded) || $decoded === '') {
                continue;
            }
            if (preg_match(RuleSet::BINARY_PHP_PATTERN, $decoded, $match, PREG_OFFSET_CAPTURE) === 1) {
                return new Finding(
                    $rule->code,
                    $rule->mode,
                    'base64 ' . Payload::snippet($key, $decoded, $match[0][1], strlen($match[0][0]))
                );
            }
        }
        return null;
    }

    private function scanKeys(Payload $payload, Rule $rule, RuleSet $rules): ?Finding
    {
        foreach ($payload->keys() as [$path, $key]) {
            if ($rules->isSuspiciousKey($key)) {
                return new Finding($rule->code, $rule->mode, Payload::snippet('', 'key ' . $path, 0, 0));
            }
        }

        $depth = $payload->depth();
        if ($depth > $rules->getMaxDepth()) {
            $shown = $depth === PHP_INT_MAX ? '>512' : (string) $depth;
            return new Finding($rule->code, $rule->mode, sprintf('nesting depth %s, limit %d', $shown, $rules->getMaxDepth()));
        }

        return null;
    }
}
