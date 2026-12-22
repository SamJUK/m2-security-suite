<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Test\Unit\Service;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\ContentSignatures;
use SamJUK\SecurityCsp\Service\OriginClassifier;
use SamJUK\SecurityCsp\Test\Unit\ConfigStub;

class OriginClassifierTest extends TestCase
{
    use ConfigStub;

    private const HOSTS = ['store.test'];

    public function testSameDirectiveAndHostShareOneOriginAcrossPagesAndQueries(): void
    {
        $classifier = $this->classifier();
        $a = $classifier->classify($this->report(['blocked_uri' => 'https://evil-skim.test/x.js?v=1', 'document_uri' => 'https://store.test/checkout/?token=secret']), self::HOSTS);
        $b = $classifier->classify($this->report(['blocked_uri' => 'https://EVIL-skim.test/y.js', 'document_uri' => 'https://store.test/catalog/product/view/id/5', 'directive' => 'script-src']), self::HOSTS);

        $this->assertSame($a['origin_key'], $b['origin_key']);
        $this->assertSame('script-src', $a['directive']);
        $this->assertSame('evil-skim.test', $a['blocked_host']);
        $this->assertSame('https://store.test/checkout/', $a['document_uri']);
        $this->assertSame('https://evil-skim.test/x.js', $a['blocked_uri']);
        $this->assertSame('/checkout/', $a['route']);
    }

    public function testDifferentDirectiveIsADifferentOrigin(): void
    {
        $classifier = $this->classifier();
        $script = $classifier->classify($this->report(), self::HOSTS);
        $connect = $classifier->classify($this->report(['directive' => 'connect-src']), self::HOSTS);
        $this->assertNotSame($script['origin_key'], $connect['origin_key']);
    }

    #[DataProvider('severities')]
    public function testSeverity(array $report, array $config, string $expected): void
    {
        $this->assertSame($expected, $this->classifier($config)->classify($this->report($report), self::HOSTS)['severity']);
    }

    public static function severities(): array
    {
        return [
            'script on checkout' => [[], [], Severity::HIGH],
            'form-action on onepage' => [['directive' => 'form-action', 'document_uri' => 'https://store.test/onepage/'], [], Severity::HIGH],
            'script on a product page' => [['document_uri' => 'https://store.test/some-product.html'], [], Severity::MEDIUM],
            'payment word inside a CMS path is not a payment route' => [['document_uri' => 'https://store.test/about-checkout-options'], [], Severity::MEDIUM],
            'image on checkout' => [['directive' => 'img-src'], [], Severity::LOW],
            'skimmer domain' => [[], ['samjuk_security_csp/general/skimmer_domains' => "evil-skim.test"], Severity::CRITICAL],
            'skimmer subdomain' => [['blocked_uri' => 'https://cdn.evil-skim.test/x.js'], ['samjuk_security_csp/general/skimmer_domains' => "evil-skim.test"], Severity::CRITICAL],
            'skimmer list is not a substring match' => [[], ['samjuk_security_csp/general/skimmer_domains' => "skim.test"], Severity::HIGH],
            'signature in the sample' => [['blocked_uri' => 'inline', 'sample' => 'new WebSocket("wss://x")'], [], Severity::CRITICAL],
        ];
    }

    #[DataProvider('noise')]
    public function testDropsNoise(array $report, array $config, string $reason): void
    {
        $classifier = $this->classifier($config);
        $this->assertNull($classifier->classify($this->report($report), self::HOSTS));
        $this->assertSame($reason, $classifier->getLastIgnoreReason());
    }

    public static function noise(): array
    {
        return [
            'chrome extension' => [['blocked_uri' => 'chrome-extension://abc/inject.js'], [], OriginClassifier::IGNORE_EXTENSION],
            'firefox extension' => [['blocked_uri' => 'moz-extension://abc/inject.js'], [], OriginClassifier::IGNORE_EXTENSION],
            'safari extension' => [['blocked_uri' => 'safari-web-extension://abc/x.js'], [], OriginClassifier::IGNORE_EXTENSION],
            'extension injected inline' => [['blocked_uri' => 'inline', 'source_file' => 'chrome-extension://abc/content.js'], [], OriginClassifier::IGNORE_EXTENSION],
            'about:blank' => [['blocked_uri' => 'about:blank', 'directive' => 'frame-src'], [], OriginClassifier::IGNORE_EXTENSION],
            'data image' => [['blocked_uri' => 'data:image/png;base64,AAAA', 'directive' => 'img-src'], [], OriginClassifier::IGNORE_DATA],
            'someone else\'s page' => [['document_uri' => 'https://attacker.test/checkout/'], [], OriginClassifier::IGNORE_FOREIGN],
            'ignored host' => [['blocked_uri' => 'https://www.analytics.test/a.js'], ['samjuk_security_csp/ingest/ignored_hosts' => '*.analytics.test'], OriginClassifier::IGNORE_HOST],
            'garbage directive' => [['directive' => '<script>'], [], OriginClassifier::IGNORE_INVALID],
        ];
    }

    public function testKeepsDataUriForScripts(): void
    {
        $origin = $this->classifier()->classify($this->report(['blocked_uri' => 'data:text/javascript,alert(1)']), self::HOSTS);
        $this->assertSame('data', $origin['blocked_host']);
        $this->assertSame('data', $origin['blocked_uri']);
    }

    private function classifier(array $config = []): OriginClassifier
    {
        return new OriginClassifier($this->config($config), new ContentSignatures());
    }

    private function report(array $overrides = []): array
    {
        return $overrides + [
            'document_uri' => 'https://store.test/checkout/',
            'blocked_uri' => 'https://evil-skim.test/x.js',
            'directive' => 'script-src-elem',
            'source_file' => '',
            'line' => null,
            'sample' => '',
            'disposition' => 'enforce',
        ];
    }
}
