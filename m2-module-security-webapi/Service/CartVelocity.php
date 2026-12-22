<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Service;

use Magento\Framework\App\CacheInterface;
use SamJUK\SecurityWebapi\Model\Config;

class CartVelocity
{
    public function __construct(
        private readonly Config $config,
        private readonly CallerContext $callerContext,
        private readonly CacheInterface $cache,
        private readonly EventLogger $events
    ) {
    }

    /**
     * Counts one cart creation for the client IP.
     *
     * @return bool true when the creation must be refused
     */
    public function register(int $now): bool
    {
        $mode = $this->config->getCartVelocityMode();
        if ($mode === Config::MODE_OFF || CallerContext::isTrusted($this->callerContext->userType())) {
            return false;
        }

        $ip = $this->events->clientIp();
        $window = $this->config->getCartVelocityWindow();
        $threshold = $this->config->getCartVelocityThreshold();
        $key = 'samjuk_webapi_carts_' . sha1($ip) . '_' . intdiv($now, $window);

        $count = (int) $this->cache->load($key) + 1;
        $this->cache->save((string) $count, $key, [], $window);
        if ($count <= $threshold) {
            return false;
        }

        if ($count === $threshold + 1) {
            $this->events->medium(
                'webapi.cart_velocity.exceeded',
                sprintf('%s created more than %d carts in %d seconds', $ip, $threshold, $window),
                ['ip' => $ip, 'threshold' => $threshold, 'window' => $window, 'mode' => $mode]
            );
        }

        return $mode === Config::MODE_BLOCK;
    }
}
