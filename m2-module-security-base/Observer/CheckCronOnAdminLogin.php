<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Observer;

use Magento\Framework\App\CacheInterface;
use Magento\Framework\Event\Observer;
use Magento\Framework\Event\ObserverInterface;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityBase\Service\SelfWatch\Heartbeat;

/**
 * admin_user_authenticate_after: a stale heartbeat means suite cron is not running, so nothing
 * scheduled (alert delivery, integrity checks, retention) is happening. Raised at most daily.
 */
class CheckCronOnAdminLogin implements ObserverInterface
{
    private const THROTTLE_KEY = 'samjuk_security_cron_stale_reported';
    private const THROTTLE = 86400;

    public function __construct(
        private readonly Config $config,
        private readonly Heartbeat $heartbeat,
        private readonly CacheInterface $cache,
        private readonly SecurityEventService $eventService,
        private readonly LoggerInterface $logger
    ) {
    }

    public function execute(Observer $observer): void
    {
        if (!$observer->getEvent()->getData('result') || !$this->config->isEnabled()) {
            return;
        }

        try {
            if (!$this->heartbeat->isStale() || $this->cache->load(self::THROTTLE_KEY) !== false) {
                return;
            }
            $this->cache->save('1', self::THROTTLE_KEY, [], self::THROTTLE);

            $last = $this->heartbeat->lastRun();
            $this->eventService->high(
                'suite.cron.stale',
                'base',
                $last
                    ? sprintf('Security suite cron has not run since %s UTC', gmdate('Y-m-d H:i', $last))
                    : 'Security suite cron has never run',
                null,
                null,
                ['last_heartbeat' => $last ? gmdate('c', $last) : null]
            );
        } catch (\Throwable $e) {
            $this->logger->error('[SecurityBase] Cron staleness check failed: ' . $e->getMessage());
        }
    }
}
