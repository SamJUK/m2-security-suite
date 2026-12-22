<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Test\Unit\Service;

use Magento\Framework\App\FrontControllerInterface;
use Magento\Framework\App\Request\Http;
use Magento\Framework\App\Response\Http as Response;
use Magento\Framework\App\State;
use Magento\Framework\Controller\Result\Raw;
use Magento\Framework\Controller\Result\RawFactory;
use Magento\Framework\HTTP\Header;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Service\Allowlist;
use SamJUK\SecurityBase\Service\ClientIp;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityRatelimit\Plugin\FrontControllerPlugin;
use SamJUK\SecurityRatelimit\Service\IdentityResolver;
use SamJUK\SecurityRatelimit\Service\Limiter;
use SamJUK\SecurityRatelimit\Service\RateLimiter;
use SamJUK\SecurityRatelimit\Service\TokenSigner;
use SamJUK\SecurityRatelimit\Test\Unit\ConfigStub;

class LimiterTest extends TestCase
{
    use ConfigStub;

    private RateLimiter $rateLimiter;
    private Allowlist $allowlist;
    private array $tokens = [];

    public function testAllowlistedIpIsNeverCharged(): void
    {
        $limiter = $this->limiter();
        $this->allowlist->method('isAllowlisted')->willReturn(true);
        $this->rateLimiter->expects($this->never())->method('charge');
        $this->rateLimiter->expects($this->never())->method('isPoisoned');

        for ($i = 0; $i < 10; $i++) {
            $this->assertNull($limiter->check($this->request(), 'customer/account/createpost', 'frontend'));
        }
    }

    public function testSixthRequestOverABudgetOfFiveIsLimitedAndEnforcedInBlockMode(): void
    {
        $limiter = $this->limiter(['samjuk_security_ratelimit/general/mode' => 'block']);
        $results = [];
        for ($i = 1; $i <= 6; $i++) {
            $results[$i] = $limiter->check($this->request(), 'customer/account/createpost', 'frontend');
        }

        $this->assertNull($results[5]);
        $this->assertSame('limited', $results[6]['verdict']);
        $this->assertSame('ip:203.0.113.7', $results[6]['bucket']);
        $this->assertSame(1.0, $results[6]['cost']);
        $this->assertTrue($results[6]['enforced']);
        // tokens -1; the next request needs 2 back at 5 per 60s
        $this->assertSame(24, $results[6]['retry_after']);
    }

    public function testRetryWaitsForBothBuckets(): void
    {
        $limiter = $this->limiter([
            'samjuk_security_ratelimit/general/budget' => '60',
            'samjuk_security_ratelimit/costs/default_cost' => '8',
        ]);
        $this->tokens = ['ip:203.0.113.7' => 7, 'net:203.0.113.0/24' => -8];
        $verdict = $limiter->check($this->request(), 'checkout/cart/add', 'frontend');
        $this->assertSame(9, $verdict['retry_after']);
    }

    public function testGraphQlReturnsAnHttpResponseWhenTheBudgetRunsOut(): void
    {
        $limiter = $this->limiter([
            'samjuk_security_ratelimit/general/mode' => 'block',
            'samjuk_security_ratelimit/general/block_areas' => 'graphql',
        ]);
        $state = $this->createMock(State::class);
        $state->method('getAreaCode')->willReturn('graphql');
        $response = $this->getMockBuilder(Response::class)->disableOriginalConstructor()->onlyMethods([])->getMock();
        $plugin = new FrontControllerPlugin($limiter, $state, $response);
        $controller = $this->createMock(FrontControllerInterface::class);
        $request = $this->request();
        $request->method('getPathInfo')->willReturn('/graphql');
        $proceed = static fn () => $response;

        $this->assertSame(200, $plugin->aroundDispatch($controller, $proceed, $request)->getHttpResponseCode());
        $limited = $plugin->aroundDispatch($controller, $proceed, $request);
        $this->assertSame($response, $limited);
        $this->assertSame(429, $limited->getHttpResponseCode());
        $this->assertSame('48', (string) $limited->getHeader('Retry-After')->getFieldValue());
        $this->assertSame('{"errors":[{"message":"Too Many Requests"}]}', $limited->getContent());
    }

    public function testLogModeLimitsButDoesNotEnforce(): void
    {
        $limiter = $this->limiter();
        for ($i = 1; $i <= 6; $i++) {
            $verdict = $limiter->check($this->request(), 'customer/account/createpost', 'frontend');
        }
        $this->assertSame('limited', $verdict['verdict']);
        $this->assertFalse($verdict['enforced']);
    }

    public function testUnknownRouteIsChargedTheDefaultCostAndLimited(): void
    {
        $limiter = $this->limiter();
        for ($i = 1; $i <= 6; $i++) {
            $verdict = $limiter->check($this->request(), 'catalog/category/view', 'frontend');
        }
        $this->assertSame('limited', $verdict['verdict']);
    }

    public function testHoneypotIpIsRefusedEvenOnFreeRoutes(): void
    {
        $limiter = $this->limiter(['samjuk_security_ratelimit/general/mode' => 'block'], poisoned: true);
        $verdict = $limiter->check($this->request(), 'customer/section/load', 'frontend');
        $this->assertSame('poisoned', $verdict['verdict']);
        $this->assertTrue($verdict['enforced']);
    }

    public function testRedisDownLetsTheRequestThrough(): void
    {
        $limiter = $this->limiter(redisDown: true);
        for ($i = 1; $i <= 10; $i++) {
            $this->assertNull($limiter->check($this->request(), 'customer/account/createpost', 'frontend'));
        }
    }

    public function testDisabledAndOwnRoutesAreSkipped(): void
    {
        $this->assertNull($this->limiter(['samjuk_security_ratelimit/general/enabled' => '0'])->check($this->request(), 'graphql', 'graphql'));
        $limiter = $this->limiter();
        $this->rateLimiter->expects($this->never())->method('charge');
        $this->assertNull($limiter->check($this->request(), 'srl/token/index', 'frontend'));
    }

    private function limiter(array $config = [], bool $poisoned = false, bool $redisDown = false): Limiter
    {
        $clientIp = $this->createMock(ClientIp::class);
        $clientIp->method('get')->willReturn('203.0.113.7');
        $this->allowlist = $this->createMock(Allowlist::class);

        $this->rateLimiter = $this->createMock(RateLimiter::class);
        $this->rateLimiter->method('isPoisoned')->willReturn($poisoned);
        $this->rateLimiter->method('once')->willReturn(true);
        $this->rateLimiter->method('charge')->willReturnCallback(function (string $bucket, float $cost, float $budget) use ($redisDown) {
            if ($redisDown) {
                return null;
            }
            $this->tokens[$bucket] = ($this->tokens[$bucket] ?? $budget) - $cost;
            return ['ratio' => ($budget - $this->tokens[$bucket]) / $budget, 'tokens' => $this->tokens[$bucket]];
        });

        $signer = $this->createMock(TokenSigner::class);
        $signer->method('verify')->willReturn(false);

        $factory = $this->createMock(RawFactory::class);
        $factory->method('create')->willReturn(new Raw());
        return new Limiter(
            $this->config($config),
            $clientIp,
            $this->createMock(Header::class),
            $this->allowlist,
            new IdentityResolver($signer),
            $this->rateLimiter,
            $this->createMock(SecurityEventService::class),
            $factory
        );
    }

    private function request(): Http
    {
        return $this->createMock(Http::class);
    }
}
