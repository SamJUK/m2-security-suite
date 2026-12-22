<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Service;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\HTTP\Header;
use SamJUK\SecurityBase\Service\Allowlist;
use SamJUK\SecurityBase\Service\BlocklistService;
use SamJUK\SecurityBase\Service\ClientIp;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityRatelimit\Model\Config;

/**
 * Only the requesting IP is marked, never its network. Allowlisted addresses and verified
 * crawlers are ignored. Event and blocklist write happen at most once per IP per 10 minutes.
 */
class Honeypot
{
    public const EVENT_HIT = 'ratelimit.honeypot.hit';

    private const SAMPLE_SECONDS = 600;

    public function __construct(
        private readonly Config $config,
        private readonly ClientIp $clientIp,
        private readonly Header $header,
        private readonly Allowlist $allowlist,
        private readonly RateLimiter $rateLimiter,
        private readonly BlocklistService $blocklist,
        private readonly CacheInterface $cache,
        private readonly SecurityEventService $events
    ) {
    }

    public function spring(): void
    {
        $ip = $this->clientIp->get();
        $userAgent = $this->header->getHttpUserAgent() ?: null;
        if ($ip === ClientIp::UNKNOWN || $this->allowlist->isAllowlisted($ip, $userAgent)) {
            return;
        }

        $ttl = $this->config->getBlockTtl();
        $this->rateLimiter->poison('ip:' . $ip, $ttl);

        $claim = 'samjuk_srl_honeypot_' . sha1($ip);
        if ($this->cache->load($claim) !== false) {
            return;
        }
        $this->cache->save('1', $claim, [], self::SAMPLE_SECONDS);

        $block = $this->config->getMode() === Config::MODE_BLOCK;
        $listed = $block && $this->blocklist->blockIp(
            $ip,
            'Followed the rate limit honeypot link',
            Config::MODULE,
            gmdate('Y-m-d H:i:s', time() + $ttl),
            includeIpv6Prefix: false
        );
        $this->events->high(
            self::EVENT_HIT,
            Config::MODULE,
            sprintf('%s followed the hidden honeypot link%s', $ip, $block ? ' and is blocked for ' . $ttl . 's' : ' (log mode, not blocked)'),
            'ip',
            $ip,
            ['user_agent' => $userAgent, 'mode' => $this->config->getMode(), 'blocklisted' => (bool) $listed, 'ttl' => $ttl]
        );
    }
}
