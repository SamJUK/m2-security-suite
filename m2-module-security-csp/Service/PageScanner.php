<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Service;

use Magento\Framework\UrlInterface;
use Magento\Store\Model\StoreManagerInterface;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\ContentSignatures;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityCsp\Model\Config;
use SamJUK\SecurityCsp\Model\Hosts;
use SamJUK\SecurityCsp\Model\ResourceModel\PageBaseline;
use SamJUK\SecurityCsp\Model\ResourceModel\Script;

/**
 * PCI DSS 11.6.1: fetch the payment pages as a shopper would, compare scripts, inline scripts,
 * handlers and security headers with the last scan, and raise events on anything new, changed
 * or removed. The first scan of a path is the baseline and raises one INFO event. Nothing is
 * ever approved automatically.
 */
class PageScanner
{
    public const EVENT_BASELINE = 'csp.page.baseline_established';
    public const EVENT_FETCH_FAILED = 'csp.page.fetch_failed';
    public const EVENT_SUMMARY = 'csp.page.items_changed';

    private const MAX_ITEM_EVENTS = 10;
    private const MAX_HASHED_SCRIPTS = 40;

    /** @var array<string, string> */
    private array $bodyHashes = [];

    public function __construct(
        private readonly Config $config,
        private readonly StoreManagerInterface $storeManager,
        private readonly StoreHosts $storeHosts,
        private readonly ScanProduct $scanProduct,
        private readonly PageFetcher $fetcher,
        private readonly PageParser $parser,
        private readonly ContentSignatures $signatures,
        private readonly PageBaseline $baseline,
        private readonly Script $scripts,
        private readonly SecurityEventService $events
    ) {
    }

    /**
     * @return array<string, array{status: string, items: int, new: int, changed: int, removed: int, note: ?string}>
     */
    public function scan(): array
    {
        $store = $this->storeManager->getDefaultStoreView();
        $baseUrl = $store->getBaseUrl(UrlInterface::URL_TYPE_LINK, true);
        $this->bodyHashes = [];

        $cookies = [];
        $note = null;
        $productId = $this->scanProduct->getId((int) $store->getId());
        if ($productId === null) {
            $note = 'no product to add to the cart; checkout will redirect to the cart';
        } else {
            $warm = $this->fetcher->warmCart($baseUrl, $productId);
            $cookies = $warm['cookies'];
            $note = $warm['error'];
        }

        $results = [];
        foreach (array_unique($this->config->getScanPaths()) as $path) {
            $route = Hosts::route($path);
            $results['/' . $path] = $this->scanRoute($baseUrl . $path, $route, $cookies, $note);
        }
        return $results;
    }

    private function scanRoute(string $url, string $route, array &$cookies, ?string $note): array
    {
        $isPayment = $this->config->isPaymentPath($route);
        $response = $this->fetcher->request('GET', $url, $cookies);
        $cookies = $response['cookies'];

        if ($response['error'] !== null || $response['status'] !== 200) {
            $reason = $response['error'] ?? sprintf('HTTP %d%s', $response['status'], isset($response['headers']['location']) ? ' to ' . $response['headers']['location'] : '');
            $this->events->createEvent(
                self::EVENT_FETCH_FAILED,
                $isPayment ? Severity::HIGH : Severity::MEDIUM,
                Config::MODULE,
                sprintf('Payment page scan could not fetch %s: %s', $route, $reason),
                'csp_route',
                $route,
                ['url' => $url, 'reason' => $reason, 'cart' => $note]
            );
            return ['status' => 'failed', 'items' => 0, 'new' => 0, 'changed' => 0, 'removed' => 0, 'note' => $reason];
        }

        $items = $this->parser->parse($response['body'], $response['headers'], $url);
        $this->hashSameOriginScripts($items, $cookies);
        $trusted = $this->trustedHosts($response['headers']);

        $existing = $this->baseline->getForRoute($route);
        if (!$existing) {
            foreach ($items as $item) {
                $this->baseline->insertItem($route, $item);
                $this->recordInventory($route, $item, PageBaseline::STATUS_NEW);
            }
            $this->events->info(
                self::EVENT_BASELINE,
                Config::MODULE,
                sprintf('Payment page baseline taken for %s: %d items, all awaiting approval', $route, count($items)),
                'csp_route',
                $route,
                ['counts' => array_count_values(array_column($items, 'kind'))]
            );
            return ['status' => 'baseline', 'items' => count($items), 'new' => count($items), 'changed' => 0, 'removed' => 0, 'note' => $note];
        }

        $changes = [];
        foreach ($items as $key => $item) {
            $row = $existing[$key] ?? null;
            unset($existing[$key]);
            if ($row === null) {
                $this->baseline->insertItem($route, $item);
                $this->recordInventory($route, $item, PageBaseline::STATUS_NEW);
                $changes[] = ['new', $item, null];
            } elseif ($row['value_hash'] !== $item['value_hash'] || $row['status'] === PageBaseline::STATUS_REMOVED) {
                $this->baseline->updateItem((int) $row['baseline_id'], [
                    'value_hash' => $item['value_hash'],
                    'preview' => $item['preview'],
                    'status' => PageBaseline::STATUS_NEW,
                ]);
                $this->recordInventory($route, $item, PageBaseline::STATUS_NEW);
                $changes[] = [$row['status'] === PageBaseline::STATUS_REMOVED ? 'new' : 'changed', $item, $row];
            } else {
                $this->baseline->updateItem((int) $row['baseline_id'], []);
                $this->recordInventory($route, $item, null);
            }
        }

        $gone = array_filter($existing, fn ($row) => $row['status'] !== PageBaseline::STATUS_REMOVED);
        $this->baseline->markRemoved(array_map('intval', array_column($gone, 'baseline_id')));
        $this->scripts->markRemoved($route, array_column($gone, 'item_key'));
        foreach ($gone as $row) {
            $changes[] = ['removed', $row, $row];
        }

        $this->raise($route, $isPayment, $changes, $trusted);
        $counts = array_count_values(array_column($changes, 0));
        return [
            'status' => 'compared',
            'items' => count($items),
            'new' => $counts['new'] ?? 0,
            'changed' => $counts['changed'] ?? 0,
            'removed' => $counts['removed'] ?? 0,
            'note' => $note,
        ];
    }

    /**
     * Same-origin scripts are hashed by body too, so a tampered file under pub/static shows as
     * changed. Third-party bodies change too often to be worth it; they are keyed by URL.
     */
    private function hashSameOriginScripts(array &$items, array $cookies): void
    {
        $storeHosts = $this->storeHosts->get();
        $hashed = 0;
        foreach ($items as &$item) {
            if ($item['kind'] !== PageParser::KIND_SCRIPT || !in_array($item['host'], $storeHosts, true) || $hashed++ >= self::MAX_HASHED_SCRIPTS) {
                continue;
            }
            if (!isset($this->bodyHashes[$item['url']])) {
                $response = $this->fetcher->request('GET', $item['url'], $cookies);
                $this->bodyHashes[$item['url']] = $response['status'] === 200 ? hash('sha256', $response['body']) : 'http-' . $response['status'];
            }
            $item['value'] .= '#' . $this->bodyHashes[$item['url']];
            $item['value_hash'] = hash('sha256', $item['value']);
        }
    }

    private function recordInventory(string $route, array $item, ?string $status): void
    {
        if (in_array($item['kind'], [PageParser::KIND_SCRIPT, PageParser::KIND_INLINE], true)) {
            $this->scripts->record($route, $item, Script::SOURCE_SCAN, $status);
        }
    }

    /**
     * @return string[]|null null when the page's CSP allows scripts from any host
     */
    private function trustedHosts(array $headers): ?array
    {
        $csp = PageParser::cspScriptHosts($headers);
        if (in_array('*', $csp, true)) {
            return null;
        }
        return array_values(array_unique(array_merge($this->storeHosts->get(), $this->config->getTrustedHosts(), $csp)));
    }

    /**
     * CRITICAL items always get their own event; the rest are capped, then summarised.
     */
    private function raise(string $route, bool $isPayment, array $changes, ?array $trusted): void
    {
        $emitted = 0;
        $summary = [];
        foreach ($changes as [$verb, $item, $row]) {
            $hits = $verb === 'removed' ? [] : $this->hits($item, $trusted);
            $severity = match (true) {
                (bool) $hits => Severity::CRITICAL,
                $isPayment => Severity::HIGH,
                $verb === 'removed' => Severity::LOW,
                default => Severity::MEDIUM,
            };
            if ($severity !== Severity::CRITICAL && $emitted >= self::MAX_ITEM_EVENTS) {
                $summary[] = sprintf('%s %s %s', $verb, $item['kind'], $item['item']);
                continue;
            }
            $emitted++;
            $this->events->createEvent(
                sprintf('csp.page.%s.%s', $item['kind'], $verb),
                $severity,
                Config::MODULE,
                sprintf('%s %s on %s: %s%s', ucfirst($item['kind']), $verb, $route, $item['preview'] ?? $item['item'], $hits ? ' (matches ' . implode(', ', $hits) . ')' : ''),
                'csp_page_item',
                $route . ' ' . $item['kind'],
                [
                    'route' => $route,
                    'kind' => $item['kind'],
                    'item' => $item['item'],
                    'preview' => $item['preview'] ?? null,
                    'value_hash' => $item['value_hash'] ?? null,
                    'previous_value_hash' => $row['value_hash'] ?? null,
                    'signature_hits' => $hits,
                ]
            );
        }
        if ($summary) {
            $this->events->createEvent(
                self::EVENT_SUMMARY,
                $isPayment ? Severity::HIGH : Severity::MEDIUM,
                Config::MODULE,
                sprintf('%d more payment page changes on %s', count($summary), $route),
                'csp_route',
                $route,
                ['changes' => array_slice($summary, 0, 100)]
            );
        }
    }

    /**
     * @return string[]
     */
    private function hits(array $item, ?array $trusted): array
    {
        if (!isset($item['markup']) || $item['markup'] === '') {
            return [];
        }
        $hits = [];
        if ($item['host'] !== '' && ($domain = Hosts::match($item['host'], $this->config->getSkimmerDomains()))) {
            $hits[] = 'skimmer_domain:' . $domain;
        }
        $trustedHosts = $trusted ?? ($item['host'] !== '' ? [$item['host']] : []);
        foreach (array_keys($this->signatures->scan($item['markup'], array_map(fn ($host) => preg_replace('~^\*\.~', '', $host), $trustedHosts))) as $id) {
            $hits[] = $id;
        }
        return array_values(array_unique($hits));
    }
}
