<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Service;

use Magento\Framework\HTTP\Client\CurlFactory;
use SamJUK\SecurityCsp\Model\Config;

/**
 * Plain HTTP as an anonymous shopper: no redirects followed, cookies carried by the caller.
 */
class PageFetcher
{
    public const USER_AGENT = 'SamJUK-SecurityCsp-PageScan/1.0';

    private const MAX_BYTES = 5242880;

    public function __construct(
        private readonly CurlFactory $curlFactory,
        private readonly Config $config
    ) {
    }

    /**
     * @param array<string, string> $cookies
     * @return array{status: int, headers: array<string, string|string[]>, body: string, cookies: array<string, string>, error: ?string}
     */
    public function request(string $method, string $url, array $cookies = [], array $post = []): array
    {
        $timeout = $this->config->getScanTimeout();
        $curl = $this->curlFactory->create();
        $curl->setTimeout($timeout);
        $curl->setOptions([
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => min(5, $timeout),
            CURLOPT_MAXFILESIZE => self::MAX_BYTES,
            CURLOPT_ENCODING => '',
        ]);
        $curl->addHeader('User-Agent', self::USER_AGENT);
        $curl->setCookies($cookies);

        try {
            $method === 'POST' ? $curl->post($url, $post) : $curl->get($url);
        } catch (\Throwable $e) {
            return ['status' => 0, 'headers' => [], 'body' => '', 'cookies' => $cookies, 'error' => $e->getMessage()];
        }

        $headers = [];
        foreach ($curl->getHeaders() as $name => $value) {
            $headers[strtolower((string) $name)] = $value;
        }
        return [
            'status' => $curl->getStatus(),
            'headers' => $headers,
            'body' => (string) $curl->getBody(),
            'cookies' => $curl->getCookies() + $cookies,
            'error' => null,
        ];
    }

    /**
     * Adds one product to a fresh guest cart through the storefront. Magento takes the form key
     * from the form_key cookie (Magento\PageCache\Plugin\RegisterFormKeyFromCookie), so the
     * scan needs no page to scrape one from.
     *
     * @return array{cookies: array<string, string>, error: ?string}
     */
    public function warmCart(string $baseUrl, int $productId): array
    {
        $formKey = bin2hex(random_bytes(8));
        $response = $this->request(
            'POST',
            $baseUrl . 'checkout/cart/add/',
            ['form_key' => $formKey],
            ['product' => $productId, 'qty' => 1, 'form_key' => $formKey]
        );
        $error = $response['error'];
        if ($error === null && !in_array($response['status'], [200, 302], true)) {
            $error = 'add to cart answered HTTP ' . $response['status'];
        }
        return ['cookies' => $response['cookies'], 'error' => $error];
    }
}
