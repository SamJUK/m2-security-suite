<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Plugin;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\App\FrontControllerInterface;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\App\State;
use Magento\Framework\Controller\Result\RawFactory;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Service\BlocklistService;
use SamJUK\SecurityBase\Service\ClientIp;
use SamJUK\SecurityBase\Service\SecurityEventService;

/**
 * Suite-wide blocklist enforcement at HTTP dispatch.
 *
 * enforce_mode: off, log (one LOW blocklist.match event per IP per throttle window, about 10 minutes, request continues)
 * or block (HTTP 403). Each area (frontend, adminhtml, webapi_rest, webapi_soap, graphql) is opted
 * in separately. Allowlisted addresses are never blocked, and lookup faults fail open.
 *
 * Not covered: responses served from full-page cache (Varnish, a CDN, or Magento's built-in FPC
 * plugin, which wraps this one) never reach PHP here, so a blocked IP can still read cached pages.
 * Static and media files, health_check.php and anything else outside FrontControllerInterface are
 * also out of scope. Block at the edge for those.
 */
class BlocklistEnforcement
{
    private const LOG_THROTTLE_PREFIX = 'samjuk_blk_log_';

    public function __construct(
        private readonly Config $config,
        private readonly BlocklistService $blocklistService,
        private readonly ClientIp $clientIp,
        private readonly State $appState,
        private readonly RawFactory $rawFactory,
        private readonly CacheInterface $cache,
        private readonly SecurityEventService $eventService,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * @return \Magento\Framework\Controller\ResultInterface|\Magento\Framework\App\ResponseInterface
     */
    public function aroundDispatch(FrontControllerInterface $subject, callable $proceed, RequestInterface $request)
    {
        $mode = $this->config->getEnforceMode();
        if ($mode === Config::ENFORCE_OFF || !$this->config->isEnabled()) {
            return $proceed($request);
        }

        $area = $this->areaCode();
        if (!$this->config->isEnforcedInArea($area)) {
            return $proceed($request);
        }

        try {
            $ip = $this->clientIp->get();
            $matched = $ip !== ClientIp::UNKNOWN && $this->blocklistService->isIpBlocked($ip);
        } catch (\Throwable $e) {
            $this->logger->error('[SecurityBase] Blocklist enforcement lookup failed: ' . $e->getMessage());
            return $proceed($request);
        }

        if (!$matched) {
            return $proceed($request);
        }

        $this->recordMatch($ip, $mode, $area, $request);
        if ($mode !== Config::ENFORCE_BLOCK) {
            return $proceed($request);
        }

        $result = $this->rawFactory->create();
        $result->setHttpResponseCode(403);
        $result->setHeader('Content-Type', 'text/plain');
        $result->setContents('Forbidden');
        return $result;
    }

    private function recordMatch(string $ip, string $mode, string $area, RequestInterface $request): void
    {
        try {
            $key = self::LOG_THROTTLE_PREFIX . sha1($ip);
            if ($this->cache->load($key) !== false) {
                return;
            }
            $this->cache->save('1', $key, [], $this->config->getBlocklistLogThrottle());

            $this->eventService->low(
                'blocklist.match',
                'base',
                sprintf('Blocklisted IP %s %s in %s', $ip, $mode === Config::ENFORCE_BLOCK ? 'blocked' : 'seen', $area),
                'ip',
                $ip,
                ['mode' => $mode, 'area' => $area, 'path' => (string) $request->getPathInfo()]
            );
        } catch (\Throwable $e) {
            $this->logger->error('[SecurityBase] Could not record blocklist match: ' . $e->getMessage());
        }
    }

    private function areaCode(): string
    {
        try {
            return (string) $this->appState->getAreaCode();
        } catch (\Throwable) {
            return '';
        }
    }
}
