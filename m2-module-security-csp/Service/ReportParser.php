<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Service;

/**
 * Reads both formats Magento_Csp makes browsers send: report-uri posts
 * application/csp-report {"csp-report":{...}}, report-to posts application/reports+json
 * [{"type":"csp-violation","body":{...}}].
 */
class ReportParser
{
    public const MAX_BODY_BYTES = 65536;
    public const MAX_REPORTS = 20;

    private const CONTENT_TYPES = ['application/csp-report', 'application/reports+json', 'application/json'];
    private const MAX_FIELD_LENGTH = 2048;

    /**
     * @return array<int, array{document_uri: string, blocked_uri: string, directive: string, source_file: string, line: ?int, sample: string, disposition: string}>
     * @throws \DomainException code is the HTTP status to answer with
     */
    public function parse(string $contentType, string $body): array
    {
        $type = strtolower(trim(explode(';', $contentType)[0]));
        if (!in_array($type, self::CONTENT_TYPES, true)) {
            throw new \DomainException('Unsupported content type', 415);
        }
        if (strlen($body) > self::MAX_BODY_BYTES) {
            throw new \DomainException('Body too large', 413);
        }

        $data = json_decode($body, true, 8);
        if (!is_array($data)) {
            throw new \DomainException('Body is not JSON', 400);
        }

        if (isset($data['csp-report']) && is_array($data['csp-report'])) {
            return [$this->normalise($data['csp-report'])];
        }
        if (!array_is_list($data)) {
            throw new \DomainException('Not a CSP report', 400);
        }

        $reports = [];
        foreach ($data as $item) {
            if (count($reports) >= self::MAX_REPORTS) {
                break;
            }
            if (is_array($item) && ($item['type'] ?? null) === 'csp-violation' && is_array($item['body'] ?? null)) {
                $reports[] = $this->normalise($item['body']);
            }
        }
        return $reports;
    }

    private function normalise(array $report): array
    {
        $directive = $this->field($report, 'effective-directive', 'effectiveDirective');
        if ($directive === '') {
            $directive = explode(' ', $this->field($report, 'violated-directive', 'violatedDirective'))[0];
        }
        $line = $report['line-number'] ?? $report['lineNumber'] ?? null;

        return [
            'document_uri' => $this->field($report, 'document-uri', 'documentURL'),
            'blocked_uri' => $this->field($report, 'blocked-uri', 'blockedURL'),
            'directive' => $directive,
            'source_file' => $this->field($report, 'source-file', 'sourceFile'),
            'line' => is_numeric($line) ? max(0, (int) $line) : null,
            'sample' => $this->field($report, 'script-sample', 'sample'),
            'disposition' => $this->field($report, 'disposition', 'disposition'),
        ];
    }

    private function field(array $report, string $legacy, string $reportingApi): string
    {
        $value = $report[$legacy] ?? $report[$reportingApi] ?? '';
        return is_scalar($value) ? mb_substr(trim((string) $value), 0, self::MAX_FIELD_LENGTH) : '';
    }
}
