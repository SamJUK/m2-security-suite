<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Service;

use Magento\Framework\App\DeploymentConfig;
use SamJUK\SecurityRatelimit\Model\Config;

class RedisConnector
{
    private const TIMEOUT = 0.5;

    public function __construct(
        private readonly Config $config,
        private readonly DeploymentConfig $deploymentConfig
    ) {
    }

    /**
     * @throws \RuntimeException when no Redis is configured or it cannot be reached
     */
    public function connect(): \Credis_Client
    {
        $backend = $this->config->getBackend();
        $password = null;
        if ($backend === null) {
            $options = $this->deploymentConfig->get('cache/frontend/default/backend_options');
            if (!is_array($options) || stripos((string) $this->deploymentConfig->get('cache/frontend/default/backend'), 'redis') === false) {
                throw new \RuntimeException('No Redis configured for rate limiting and the default cache backend is not Redis');
            }
            $backend = [
                'server' => (string) ($options['server'] ?? '127.0.0.1'),
                'port' => (int) ($options['port'] ?? 6379),
                'database' => (int) ($options['database'] ?? 0),
            ];
            $password = ($options['password'] ?? null) ?: null;
        }

        $client = new \Credis_Client($backend['server'], $backend['port'], self::TIMEOUT, '', $backend['database'], $password);
        $client->setReadTimeout(self::TIMEOUT);
        $client->connect();
        return $client;
    }
}
