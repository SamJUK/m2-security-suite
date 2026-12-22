<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Test\Unit\Service;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityCsp\Service\PageParser;

class PageParserTest extends TestCase
{
    private const URL = 'https://store.test/checkout/';
    private const HEADERS = [
        'content-security-policy' => "script-src js.stripe.test *.paypal.test 'self' 'nonce-abc123' 'sha256-xyz='; frame-ancestors 'self'",
        'x-frame-options' => 'SAMEORIGIN',
        'set-cookie' => [
            'PHPSESSID=abc; expires=Wed, 30 Sep 2026 09:47:09 GMT; Max-Age=3600; path=/; domain=store.test; secure; HttpOnly; SameSite=Lax',
            'form_key=xyz; path=/; SameSite=Lax',
        ],
        'x-powered-by' => 'PHP/8.3',
    ];

    public function testExtractsEveryKindOfItem(): void
    {
        $items = $this->parse();
        $byKind = [];
        foreach ($items as $item) {
            $byKind[$item['kind']][] = $item['item'];
        }

        $this->assertSame([
            'store.test/static/frontend/Magento/luma/en_US/requirejs/require.js',
            'store.test/static/frontend/Magento/luma/en_US/requirejs-config.js',
            'js.stripe.test/v3/',
        ], $byKind['script']);
        $this->assertCount(3, $byKind['inline']);
        $this->assertCount(2, $byKind['handler']);
        $this->assertStringStartsWith('<svg onload>', $byKind['handler'][0]);
        $this->assertStringStartsWith('<img onerror>', $byKind['handler'][1]);
        $this->assertSame(['content-security-policy', 'x-frame-options', 'set-cookie PHPSESSID', 'set-cookie form_key'], $byKind['header']);
    }

    public function testStaticVersionAndPerRequestValuesDoNotChangeTheItems(): void
    {
        $first = $this->parse();
        $html = str_replace(
            ['version1727686600', 'Ab12Cd34Ef56Gh78', '"481"', '1.5', "'nonce-abc123'", 'PHPSESSID=abc'],
            ['version1800000000', 'Zz99Yy88Xx77Ww66', '"9002"', '3', "'nonce-other'", 'PHPSESSID=def'],
            file_get_contents(__DIR__ . '/../_files/checkout.html')
        );
        $headers = self::HEADERS;
        $headers['content-security-policy'] = str_replace("'nonce-abc123'", "'nonce-other'", $headers['content-security-policy']);
        $headers['set-cookie'][0] = str_replace('PHPSESSID=abc', 'PHPSESSID=def', $headers['set-cookie'][0]);
        $second = (new PageParser())->parse($html, $headers, self::URL);

        $this->assertSame(array_keys($first), array_keys($second));
        $this->assertSame(array_column($first, 'value_hash'), array_column($second, 'value_hash'));
    }

    public function testInjectedScriptAndChangedQueryShowUp(): void
    {
        $first = $this->parse();
        $html = str_replace(
            ['</head>', '?v=2'],
            ['<script src="https://evil-skim.test/s.js"></script></head>', '?v=3'],
            file_get_contents(__DIR__ . '/../_files/checkout.html')
        );
        $second = (new PageParser())->parse($html, self::HEADERS, self::URL);

        $added = array_diff_key($second, $first);
        $this->assertSame(['evil-skim.test/s.js'], array_column($added, 'item'));
        $stripe = 'script|' . hash('sha256', 'script|js.stripe.test/v3/');
        $this->assertNotSame($first[$stripe]['value_hash'], $second[$stripe]['value_hash']);
    }

    public function testCookieFlagsIgnoreValuesAndExpiry(): void
    {
        $items = $this->parse();
        $session = $items['header|' . hash('sha256', 'header|set-cookie PHPSESSID')];
        $this->assertSame('httponly; samesite=lax; secure', $session['value']);
    }

    public function testCspScriptHosts(): void
    {
        $this->assertSame(['js.stripe.test', '*.paypal.test'], PageParser::cspScriptHosts(self::HEADERS));
        $this->assertSame(['*'], PageParser::cspScriptHosts(['content-security-policy-report-only' => "default-src * 'unsafe-inline'"]));
    }

    public function testInlineShapeKeepsCodeStructureAndDropsLiterals(): void
    {
        $this->assertSame(
            PageParser::inlineShape("var k = 'abc'; x(12);"),
            PageParser::inlineShape('var k = "zzzz";  x(99);')
        );
        $this->assertNotSame(
            PageParser::inlineShape("var k = 'abc';"),
            PageParser::inlineShape("var k = atob('abc');")
        );
        $this->assertSame(
            PageParser::inlineShape("var elemRkbiJ6kMArray = document.querySelectorAll('#x'); elemRkbiJ6kMArray.forEach(f);"),
            PageParser::inlineShape("var elemikmJc65VArray = document.querySelectorAll('#x'); elemikmJc65VArray.forEach(f);")
        );
        $this->assertSame(
            PageParser::inlineShape('{"a":{"b":"1","list":[1,2,3]}}', 'text/x-magento-init'),
            PageParser::inlineShape('{"a":{"list":[7],"b":"2"}}', 'text/x-magento-init')
        );
    }

    private function parse(): array
    {
        return (new PageParser())->parse(file_get_contents(__DIR__ . '/../_files/checkout.html'), self::HEADERS, self::URL);
    }
}
