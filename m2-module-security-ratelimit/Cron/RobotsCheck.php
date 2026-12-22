<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityRatelimit\Cron;

use SamJUK\SecurityBase\Service\SelfWatch\ScanHistory;
use Magento\Framework\HTTP\Client\CurlFactory;
use Magento\Framework\UrlInterface;
use Magento\Store\Model\StoreManagerInterface;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityRatelimit\Model\Config;

/**
 * robots.txt belongs to the merchant, so the module never writes it. Once a day it checks the
 * live file keeps well-behaved crawlers away from the honeypot.
 */
class RobotsCheck
{
    public const EVENT = 'ratelimit.honeypot.robots_missing';

    public function __construct(
        private readonly Config $config,
        private readonly StoreManagerInterface $storeManager,
        private readonly CurlFactory $curlFactory,
        private readonly SecurityEventService $events,
        private readonly ScanHistory $history
    ) {
    }

    public function execute(): void
    {
        if (!$this->config->isHoneypotEnabled()) {
            return;
        }
        $this->history->run('robots', function (): bool {
            $slug = $this->config->getHoneypotSlug();
            return $slug !== '' && $this->check($slug);
        });
    }

    private function check(string $slug): bool
    {
        $url = $this->storeManager->getDefaultStoreView()->getBaseUrl(UrlInterface::URL_TYPE_LINK, true) . 'robots.txt';
        $line = 'Disallow: /' . $slug;

        $curl = $this->curlFactory->create();
        $curl->setTimeout(10);
        try {
            $curl->get($url);
            $status = $curl->getStatus();
            $body = (string) $curl->getBody();
        } catch (\Throwable $e) {
            $status = 0;
            $body = '';
        }
        if ($status === 200 && self::hasDisallow($body, $slug)) {
            return true;
        }
        $this->events->low(
            self::EVENT,
            Config::MODULE,
            sprintf('robots.txt at %s does not contain "%s"; crawlers that ignore nofollow may hit the honeypot', $url, $line),
            'url',
            $url,
            ['http_status' => $status, 'expected_line' => $line]
        );
        return $status === 200;
    }

    public static function hasDisallow(string $robots, string $slug): bool
    {
        return (bool) preg_match('~^\s*Disallow:\s*/' . preg_quote($slug, '~') . '/?\s*$~mi', $robots);
    }
}
