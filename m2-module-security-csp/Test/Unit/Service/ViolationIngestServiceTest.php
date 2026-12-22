<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Test\Unit\Service;

use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\ContentSignatures;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityCsp\Model\ResourceModel\Script;
use SamJUK\SecurityCsp\Service\OriginClassifier;
use SamJUK\SecurityCsp\Service\StoreHosts;
use SamJUK\SecurityCsp\Service\Throttle;
use SamJUK\SecurityCsp\Service\ViolationIngestService;
use SamJUK\SecurityCsp\Test\Unit\ConfigStub;
use SamJUK\SecurityCsp\Test\Unit\Fake\InMemoryOrigin;

class ViolationIngestServiceTest extends TestCase
{
    use ConfigStub;

    private InMemoryOrigin $origins;
    private array $events = [];
    private array $claims = [];
    private int $hourCount = 0;
    private Script $scripts;

    public function testTwoReportsForOneOriginRaiseOneEventAndCountTwo(): void
    {
        $service = $this->service();
        $this->scripts->expects($this->exactly(2))->method('recordFromReport')->with('/checkout/', 'evil-skim.test', '/x.js');

        $service->ingest([$this->report()]);
        $service->ingest([$this->report(['document_uri' => 'https://store.test/checkout/?page=2'])]);

        $this->assertCount(1, $this->events);
        $this->assertSame(['csp.violation.new_origin', Severity::HIGH], $this->events[0]);
        $this->assertSame(2, current($this->origins->rows)['report_count']);
        $this->assertCount(1, $this->origins->samples);
    }

    public function testEscalatesOnceWhenTheSameOriginTurnsUpOnAPaymentRoute(): void
    {
        $service = $this->service();
        $service->ingest([$this->report(['document_uri' => 'https://store.test/women.html'])]);
        $service->ingest([$this->report()]);
        $service->ingest([$this->report()]);

        $this->assertSame([
            ['csp.violation.new_origin', Severity::MEDIUM],
            ['csp.violation.escalated', Severity::HIGH],
        ], $this->events);
    }

    public function testOriginQuietLongerThanTheWindowAlertsAgain(): void
    {
        $service = $this->service();
        $service->ingest([$this->report()]);
        $key = array_key_first($this->origins->rows);
        $this->origins->rows[$key]['last_seen'] = gmdate('Y-m-d H:i:s', time() - 31 * 86400);
        $service->ingest([$this->report()]);

        $this->assertCount(2, $this->events);
        $this->assertSame('csp.violation.new_origin', $this->events[1][0]);
    }

    public function testNoiseIsNotStored(): void
    {
        $stats = $this->service()->ingest([$this->report(['blocked_uri' => 'chrome-extension://abc/x.js'])]);
        $this->assertSame(['accepted' => 0, 'ignored' => 1, 'alerted' => 0], $stats);
        $this->assertSame([], $this->origins->rows);
    }

    public function testAlertCapHoldsBackNonCriticalButNeverCritical(): void
    {
        $service = $this->service(['samjuk_security_csp/ingest/alerts_per_hour' => '1', 'samjuk_security_csp/general/skimmer_domains' => 'known-bad.test']);
        $service->ingest([
            $this->report(['blocked_uri' => 'https://a.test/x.js']),
            $this->report(['blocked_uri' => 'https://b.test/x.js']),
            $this->report(['blocked_uri' => 'https://c.test/x.js']),
            $this->report(['blocked_uri' => 'https://known-bad.test/x.js']),
        ]);

        $this->assertSame([
            ['csp.violation.new_origin', Severity::HIGH],
            ['csp.violation.alert_cap', Severity::HIGH],
            ['csp.violation.new_origin', Severity::CRITICAL],
        ], $this->events);
        $this->assertCount(4, $this->origins->rows);
    }

    private function service(array $config = []): ViolationIngestService
    {
        $this->origins = new InMemoryOrigin();
        $this->scripts = $this->createMock(Script::class);

        $throttle = $this->createMock(Throttle::class);
        $throttle->method('claim')->willReturnCallback(function (string $key) {
            $first = !isset($this->claims[$key]);
            $this->claims[$key] = true;
            return $first;
        });
        $throttle->method('incrementHour')->willReturnCallback(fn () => ++$this->hourCount);

        $hosts = $this->createMock(StoreHosts::class);
        $hosts->method('get')->willReturn(['store.test']);

        $events = $this->createMock(SecurityEventService::class);
        $events->method('createEvent')->willReturnCallback(function (string $type, string $severity) {
            $this->events[] = [$type, $severity];
            return $this->createMock(\SamJUK\SecurityBase\Api\Data\SecurityEventInterface::class);
        });
        $events->method('high')->willReturnCallback(function (string $type) {
            $this->events[] = [$type, Severity::HIGH];
            return $this->createMock(\SamJUK\SecurityBase\Api\Data\SecurityEventInterface::class);
        });

        $cfg = $this->config($config);
        return new ViolationIngestService(
            $cfg,
            new OriginClassifier($cfg, new ContentSignatures()),
            $hosts,
            $this->origins,
            $this->scripts,
            $throttle,
            $events,
            $this->createMock(LoggerInterface::class)
        );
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
