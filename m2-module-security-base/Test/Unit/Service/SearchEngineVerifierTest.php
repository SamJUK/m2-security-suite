<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Service;

use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Service\SearchEngineVerifier;
use SamJUK\SecurityBase\Test\Unit\Fake\ArrayCache;

class SearchEngineVerifierTest extends TestCase
{
    public function testForwardConfirmedReverseDnsIsVerifiedAndCached(): void
    {
        $verifier = $this->verifier(['66.249.66.1' => 'crawl-66-249-66-1.googlebot.com'], ['crawl-66-249-66-1.googlebot.com' => ['66.249.66.1']]);

        $this->assertTrue($verifier->isVerified('66.249.66.1', 'Mozilla/5.0 (compatible; Googlebot/2.1)'));
        $this->assertTrue($verifier->isVerified('66.249.66.1', 'Googlebot'));
        $this->assertSame(1, $verifier->lookups);
    }

    public function testSpoofedPtrWithoutForwardConfirmationFails(): void
    {
        $verifier = $this->verifier(['6.6.6.6' => 'fake.googlebot.com'], ['fake.googlebot.com' => ['66.249.66.1']]);
        $this->assertFalse($verifier->isVerified('6.6.6.6', 'Googlebot'));
    }

    public function testWrongDomainFails(): void
    {
        $verifier = $this->verifier(['6.6.6.6' => 'googlebot.com.evil.example'], ['googlebot.com.evil.example' => ['6.6.6.6']]);
        $this->assertFalse($verifier->isVerified('6.6.6.6', 'Googlebot'));
    }

    public function testNonCrawlerUserAgentSkipsDns(): void
    {
        $verifier = $this->verifier([], []);
        $this->assertFalse($verifier->isVerified('66.249.66.1', 'curl/8'));
        $this->assertSame(0, $verifier->lookups);
    }

    private function verifier(array $ptr, array $forward): SearchEngineVerifier
    {
        return new class (new ArrayCache(), $ptr, $forward) extends SearchEngineVerifier {
            public int $lookups = 0;

            public function __construct(ArrayCache $cache, private array $ptr, private array $forward)
            {
                parent::__construct($cache);
            }

            protected function reverseLookup(string $ip): ?string
            {
                $this->lookups++;
                return $this->ptr[$ip] ?? null;
            }

            protected function forwardLookup(string $host, bool $ipv6): array
            {
                return $this->forward[$host] ?? [];
            }
        };
    }
}
