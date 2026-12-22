<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Service;

use Magento\Framework\App\RequestInterface;
use Magento\Framework\Controller\Result\Raw;
use Magento\Framework\Controller\Result\RawFactory;
use Magento\Framework\HTTP\Header;
use SamJUK\SecurityBase\Service\Allowlist;
use SamJUK\SecurityBase\Service\ClientIp;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityRatelimit\Model\Config;

class Limiter
{
    public const VERDICT_LIMITED = 'limited';
    public const VERDICT_POISONED = 'poisoned';
    public const EVENT_LIMITED = 'ratelimit.request.limited';
    public const EVENT_POISONED = 'ratelimit.request.honeypot_ip';

    public function __construct(
        private readonly Config $config,
        private readonly ClientIp $clientIp,
        private readonly Header $header,
        private readonly Allowlist $allowlist,
        private readonly IdentityResolver $identityResolver,
        private readonly RateLimiter $rateLimiter,
        private readonly SecurityEventService $events,
        private readonly RawFactory $rawFactory
    ) {
    }

    /**
     * Charges the request and returns a verdict when it is over budget or from a honeypot IP.
     * Logs it (once per bucket per window) and says whether the area enforces it.
     *
     * @return array{verdict: string, key: string, area: string, ip: string, bucket: string, cost: float, ratio: float, retry_after: int, enforced: bool}|null
     */
    public function check(RequestInterface $request, string $key, string $area): ?array
    {
        if (!$this->config->isEnabled() || $key === '' || str_starts_with($key, 'srl/')) {
            return null;
        }
        $ip = $this->clientIp->get();
        if ($ip === ClientIp::UNKNOWN || $this->allowlist->isAllowlisted($ip, $this->header->getHttpUserAgent() ?: null)) {
            return null;
        }

        $verdict = $this->evaluate($request, $key, $ip);
        if ($verdict === null) {
            return null;
        }
        $verdict['area'] = $area;
        $verdict['enforced'] = $this->config->isBlockingIn($area);
        $this->log($verdict);
        return $verdict;
    }

    public function response(array $verdict): Raw
    {
        $poisoned = $verdict['verdict'] === self::VERDICT_POISONED;
        $message = $poisoned ? 'Forbidden' : 'Too Many Requests';
        $body = $verdict['area'] === 'graphql' ? ['errors' => [['message' => $message]]] : ['message' => $message];

        $result = $this->rawFactory->create();
        $result->setHttpResponseCode($poisoned ? 403 : 429);
        $result->setHeader('Content-Type', 'application/json', true);
        $result->setHeader('Cache-Control', 'no-store', true);
        if (!$poisoned) {
            $result->setHeader('Retry-After', (string) $verdict['retry_after'], true);
        }
        $result->setContents((string) json_encode($body));
        return $result;
    }

    private function evaluate(RequestInterface $request, string $key, string $ip): ?array
    {
        if ($this->rateLimiter->isPoisoned('ip:' . $ip)) {
            return $this->verdict(self::VERDICT_POISONED, $key, $ip, 'ip:' . $ip, 0.0, 0.0, 0);
        }

        $cost = $this->config->getCostFor($key);
        if ($cost <= 0) {
            return null;
        }
        $identity = $this->identityResolver->resolve($request, $ip);
        $cost *= $identity['cost_multiplier'];
        $window = $this->config->getWindowSeconds();
        $budget = $this->config->getBudget();

        $worst = null;
        $retryAfter = 1;
        foreach ($identity['buckets'] as $bucket => $multiplier) {
            $result = $this->rateLimiter->charge($bucket, $cost, $budget * $multiplier, $window);
            if ($result === null) {
                return null;
            }
            $rate = $budget * $multiplier / $window;
            $retryAfter = max($retryAfter, (int) ceil(($cost - $result['tokens']) / $rate));
            if ($worst === null || $result['ratio'] > $worst['ratio']) {
                $worst = $result + ['bucket' => $bucket];
            }
        }
        if ($worst === null || $worst['ratio'] <= 1.0) {
            return null;
        }
        return $this->verdict(self::VERDICT_LIMITED, $key, $ip, $worst['bucket'], $cost, $worst['ratio'], $retryAfter);
    }

    private function verdict(string $verdict, string $key, string $ip, string $bucket, float $cost, float $ratio, int $retryAfter): array
    {
        return [
            'verdict' => $verdict,
            'key' => $key,
            'ip' => $ip,
            'bucket' => $bucket,
            'cost' => round($cost, 3),
            'ratio' => round($ratio, 3),
            'retry_after' => $retryAfter,
        ];
    }

    private function log(array $verdict): void
    {
        if (!$this->rateLimiter->once('evt:' . $verdict['verdict'] . ':' . $verdict['bucket'], $this->config->getWindowSeconds())) {
            return;
        }
        $poisoned = $verdict['verdict'] === self::VERDICT_POISONED;
        $this->events->medium(
            $poisoned ? self::EVENT_POISONED : self::EVENT_LIMITED,
            Config::MODULE,
            sprintf(
                '%s %s on %s (%s)%s',
                $poisoned ? 'Honeypot IP' : 'Over budget:',
                $poisoned ? $verdict['ip'] . ' requested' : $verdict['bucket'] . ' at ' . $verdict['ratio'] . 'x, cost ' . $verdict['cost'],
                $verdict['key'],
                $verdict['area'],
                $verdict['enforced'] ? ', refused' : ', allowed (' . $this->config->getMode() . ' mode)'
            ),
            'ip',
            $verdict['ip'],
            $verdict + ['mode' => $this->config->getMode()]
        );
    }
}
