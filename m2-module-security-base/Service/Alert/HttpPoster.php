<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Alert;

use Magento\Framework\HTTP\Client\CurlFactory;

/**
 * JSON POST with a 3s connect / 5s total budget, no redirects, http(s) only.
 */
class HttpPoster
{
    public const CONNECT_TIMEOUT = 3;
    public const TOTAL_TIMEOUT = 5;

    public function __construct(
        private readonly CurlFactory $curlFactory
    ) {
    }

    /**
     * @param array<string, string> $headers
     * @throws \RuntimeException on transport errors and non-2xx responses
     */
    public function post(string $url, string $body, array $headers = []): int
    {
        $curl = $this->curlFactory->create();
        $curl->setOptions([
            CURLOPT_CONNECTTIMEOUT => self::CONNECT_TIMEOUT,
            CURLOPT_TIMEOUT => self::TOTAL_TIMEOUT,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
        ]);
        $curl->setHeaders($headers + ['Content-Type' => 'application/json']);

        try {
            $curl->post($url, $body);
        } catch (\Exception $e) {
            throw new \RuntimeException('Transport error: ' . $e->getMessage(), 0, $e);
        }

        $status = (int) $curl->getStatus();
        if ($status < 200 || $status >= 300) {
            throw new \RuntimeException(sprintf('HTTP %d: %s', $status, mb_substr((string) $curl->getBody(), 0, 200)));
        }
        return $status;
    }
}
