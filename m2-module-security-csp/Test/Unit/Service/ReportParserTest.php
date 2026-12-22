<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Test\Unit\Service;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityCsp\Service\ReportParser;

class ReportParserTest extends TestCase
{
    public function testReadsReportUriFormat(): void
    {
        $body = json_encode(['csp-report' => [
            'document-uri' => 'https://store.test/checkout/',
            'blocked-uri' => 'https://evil-skim.test/x.js',
            'violated-directive' => 'script-src-elem',
            'effective-directive' => 'script-src-elem',
            'source-file' => 'https://store.test/static/a.js',
            'line-number' => 12,
            'script-sample' => '',
            'disposition' => 'enforce',
        ]]);

        $reports = (new ReportParser())->parse('application/csp-report', $body);

        $this->assertCount(1, $reports);
        $this->assertSame('https://evil-skim.test/x.js', $reports[0]['blocked_uri']);
        $this->assertSame('script-src-elem', $reports[0]['directive']);
        $this->assertSame('https://store.test/checkout/', $reports[0]['document_uri']);
        $this->assertSame(12, $reports[0]['line']);
        $this->assertSame('enforce', $reports[0]['disposition']);
    }

    public function testReadsReportingApiFormatAndSkipsOtherReportTypes(): void
    {
        $body = json_encode([
            ['type' => 'csp-violation', 'age' => 1, 'url' => 'https://store.test/checkout/', 'body' => [
                'documentURL' => 'https://store.test/checkout/',
                'blockedURL' => 'inline',
                'effectiveDirective' => 'script-src-elem',
                'sourceFile' => 'https://store.test/checkout/',
                'lineNumber' => 3,
                'sample' => 'var a=atob("x")',
                'disposition' => 'enforce',
            ]],
            ['type' => 'deprecation', 'body' => ['id' => 'x']],
        ]);

        $reports = (new ReportParser())->parse('application/reports+json; charset=utf-8', $body);

        $this->assertCount(1, $reports);
        $this->assertSame('inline', $reports[0]['blocked_uri']);
        $this->assertSame('var a=atob("x")', $reports[0]['sample']);
        $this->assertSame(3, $reports[0]['line']);
    }

    public function testFallsBackToViolatedDirectiveFirstToken(): void
    {
        $body = json_encode(['csp-report' => ['violated-directive' => 'script-src https://a.test', 'blocked-uri' => 'eval']]);
        $this->assertSame('script-src', (new ReportParser())->parse('application/csp-report', $body)[0]['directive']);
    }

    public function testCapsReportsPerRequest(): void
    {
        $item = ['type' => 'csp-violation', 'body' => ['blockedURL' => 'https://a.test/x.js', 'effectiveDirective' => 'script-src']];
        $body = json_encode(array_fill(0, 50, $item));
        $this->assertCount(ReportParser::MAX_REPORTS, (new ReportParser())->parse('application/reports+json', $body));
    }

    public function testRejectsWrongContentType(): void
    {
        $this->expectExceptionCode(415);
        (new ReportParser())->parse('text/plain', '{"csp-report":{}}');
    }

    public function testRejectsOversizedBody(): void
    {
        $this->expectExceptionCode(413);
        (new ReportParser())->parse('application/csp-report', str_repeat(' ', ReportParser::MAX_BODY_BYTES + 1));
    }

    public function testRejectsNonJsonAndBareObjects(): void
    {
        $parser = new ReportParser();
        foreach (['not json', '{"blocked-uri":"https://a.test"}'] as $body) {
            try {
                $parser->parse('application/csp-report', $body);
                $this->fail('Expected rejection of ' . $body);
            } catch (\DomainException $e) {
                $this->assertSame(400, $e->getCode());
            }
        }
    }
}
