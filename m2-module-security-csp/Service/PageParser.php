<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Service;

/**
 * What a browser receives on a page, as items a scan can diff: external scripts (keyed by host
 * and path, static version segment removed), inline scripts (keyed by their shape: string and
 * number literals blanked, JSON reduced to its keys, so per-request values do not churn),
 * on*= handlers, and security headers (CSP nonces removed, cookies reduced to their flags).
 */
class PageParser
{
    public const KIND_SCRIPT = 'script';
    public const KIND_INLINE = 'inline';
    public const KIND_HANDLER = 'handler';
    public const KIND_HEADER = 'header';

    public const HEADERS = [
        'content-security-policy',
        'content-security-policy-report-only',
        'strict-transport-security',
        'x-frame-options',
        'x-content-type-options',
        'referrer-policy',
        'permissions-policy',
        'report-to',
        'reporting-endpoints',
    ];

    private const JS_LITERALS = '~"(?:[^"\\\\\n]++|\\\\.)*+"|\'(?:[^\'\\\\\n]++|\\\\.)*+\'|`(?:[^`\\\\]++|\\\\.)*+`~s';
    private const JS_NUMBERS = '~(?<![\w$])\d+(?:\.\d+)?(?![\w$])~';
    // Magento\Framework\View\Helper\SecureHtmlRenderer names its variables with random suffixes.
    private const SECURE_RENDERER_IDS = '~\b(elem|listenedElement)[A-Za-z0-9]{8,10}(?=Array\b)~';
    private const PREVIEW_LENGTH = 200;
    private const HEADER_PREVIEW_LENGTH = 2000;

    /**
     * @param array<string, string|string[]> $headers lower-case names; set-cookie is a list
     * @return array<string, array{kind: string, item: string, item_key: string, value: string, value_hash: string, preview: string, host: string, path: string, url: string, markup: string}>
     *         keyed by kind|item_key
     */
    public function parse(string $html, array $headers, string $pageUrl): array
    {
        $items = [];
        $dom = $this->load($html);
        if ($dom !== null) {
            foreach ($dom->getElementsByTagName('script') as $script) {
                $src = trim($script->getAttribute('src'));
                if ($src !== '') {
                    $this->add($items, $this->scriptItem($src, $pageUrl));
                } elseif (trim($script->textContent) !== '') {
                    $this->add($items, $this->inlineItem($script->textContent, strtolower(trim($script->getAttribute('type')))));
                }
            }
            foreach ((new \DOMXPath($dom))->query('//@*[starts-with(name(), "on")]') ?: [] as $attribute) {
                if (preg_match('~^on[a-z]+$~', $attribute->nodeName)) {
                    $this->add($items, $this->handlerItem($attribute->ownerElement->nodeName, $attribute->nodeName, (string) $attribute->nodeValue));
                }
            }
        }
        foreach ($this->headerItems($headers) as $item) {
            $this->add($items, $item);
        }
        return $items;
    }

    /**
     * Host sources the page's own CSP allows scripts from. "*" means any host.
     *
     * @return string[]
     */
    public static function cspScriptHosts(array $headers): array
    {
        $hosts = [];
        foreach (['content-security-policy', 'content-security-policy-report-only'] as $name) {
            $policies = [];
            foreach (explode(';', (string) self::headerValue($headers, $name)) as $directive) {
                $tokens = preg_split('~\s+~', trim($directive)) ?: [];
                $policies[strtolower((string) array_shift($tokens))] = $tokens;
            }
            $sources = $policies['script-src-elem'] ?? $policies['script-src'] ?? $policies['default-src'] ?? [];
            foreach ($sources as $source) {
                if ($source === '' || $source[0] === "'" || str_ends_with($source, ':')) {
                    continue;
                }
                $host = strtolower((string) preg_replace('~^[a-z][a-z0-9+.-]*://~i', '', $source));
                $host = (string) preg_replace('~[/:].*$~', '', $host);
                if ($host !== '') {
                    $hosts[$host] = true;
                }
            }
        }
        return array_keys($hosts);
    }

    public static function inlineShape(string $body, string $type = ''): string
    {
        $body = trim($body);
        if (str_contains($type, 'json') || $type === 'text/x-magento-init') {
            $data = json_decode($body, true);
            if (is_array($data)) {
                return 'json:' . self::jsonShape($data);
            }
        }
        $shape = (string) preg_replace(self::JS_LITERALS, '""', $body);
        $shape = (string) preg_replace(self::SECURE_RENDERER_IDS, '$1', $shape);
        $shape = (string) preg_replace(self::JS_NUMBERS, '0', $shape);
        return 'js:' . trim((string) preg_replace('~\s+~', ' ', $shape));
    }

    public static function normaliseHeader(string $name, string $value): string
    {
        if (str_starts_with($name, 'content-security-policy')) {
            $value = (string) preg_replace("~'nonce-[^']*'~i", '', $value);
        }
        return trim((string) preg_replace('~\s+~', ' ', $value));
    }

    private function load(string $html): ?\DOMDocument
    {
        if (trim($html) === '') {
            return null;
        }
        $dom = new \DOMDocument();
        $previous = libxml_use_internal_errors(true);
        $loaded = $dom->loadHTML('<?xml encoding="UTF-8">' . $html, LIBXML_NONET | LIBXML_COMPACT | LIBXML_NOERROR | LIBXML_NOWARNING);
        libxml_clear_errors();
        libxml_use_internal_errors($previous);
        return $loaded ? $dom : null;
    }

    private function scriptItem(string $src, string $pageUrl): array
    {
        $url = $this->absolute($src, $pageUrl);
        $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
        if (!in_array($scheme, ['http', 'https'], true)) {
            $item = $scheme . ':' . substr(hash('sha256', $url), 0, 16);
            return $this->item(self::KIND_SCRIPT, $item, $url, $url, '', '', $url, '<script src="' . htmlspecialchars($url) . '"></script>');
        }
        $host = strtolower((string) parse_url($url, PHP_URL_HOST));
        $path = (string) preg_replace('~/version\d+/~', '/', (string) (parse_url($url, PHP_URL_PATH) ?: '/'));
        $query = parse_url($url, PHP_URL_QUERY);
        $item = $host . $path;
        return $this->item(
            self::KIND_SCRIPT,
            $item,
            $item . (is_string($query) ? '?' . $query : ''),
            $url,
            $host,
            $path,
            $url,
            '<script src="' . htmlspecialchars($url) . '"></script>'
        );
    }

    private function inlineItem(string $body, string $type): array
    {
        $shape = self::inlineShape($body, $type);
        $preview = ($type !== '' ? '[' . $type . '] ' : '') . trim((string) preg_replace('~\s+~', ' ', $body));
        return $this->item(self::KIND_INLINE, 'inline:' . hash('sha256', $shape), $shape, $preview, '', '', '', '<script>' . $body . '</script>');
    }

    private function handlerItem(string $tag, string $attribute, string $value): array
    {
        $tag = strtolower($tag);
        $value = trim((string) preg_replace('~\s+~', ' ', $value));
        $markup = sprintf('<%s %s="%s">', $tag, $attribute, htmlspecialchars($value));
        return $this->item(
            self::KIND_HANDLER,
            sprintf('<%s %s> %s', $tag, $attribute, substr(hash('sha256', $value), 0, 16)),
            $value,
            $markup,
            '',
            '',
            '',
            $markup
        );
    }

    /**
     * @return array[]
     */
    private function headerItems(array $headers): array
    {
        $items = [];
        foreach (self::HEADERS as $name) {
            $value = self::headerValue($headers, $name);
            if ($value !== null) {
                $value = self::normaliseHeader($name, $value);
                $items[] = $this->item(self::KIND_HEADER, $name, $value, $name . ': ' . $value, '', '', '', '');
            }
        }
        foreach ((array) ($headers['set-cookie'] ?? []) as $line) {
            $parts = array_map('trim', explode(';', (string) $line));
            $name = trim(explode('=', (string) array_shift($parts), 2)[0]);
            if ($name === '') {
                continue;
            }
            $flags = [];
            foreach ($parts as $part) {
                [$key, $value] = array_pad(explode('=', $part, 2), 2, '');
                $key = strtolower(trim($key));
                if (in_array($key, ['secure', 'httponly'], true)) {
                    $flags[] = $key;
                } elseif ($key === 'samesite') {
                    $flags[] = 'samesite=' . strtolower(trim($value));
                }
            }
            sort($flags);
            $value = $flags ? implode('; ', $flags) : 'no flags';
            $items[] = $this->item(self::KIND_HEADER, 'set-cookie ' . $name, $value, 'set-cookie ' . $name . ': ' . $value, '', '', '', '');
        }
        return $items;
    }

    private static function headerValue(array $headers, string $name): ?string
    {
        $value = $headers[$name] ?? null;
        if (is_array($value)) {
            $value = implode(', ', $value);
        }
        return $value === null ? null : (string) $value;
    }

    private static function jsonShape(mixed $data): string
    {
        if (!is_array($data)) {
            return get_debug_type($data);
        }
        if (array_is_list($data)) {
            $shapes = array_unique(array_map([self::class, 'jsonShape'], $data));
            sort($shapes);
            return '[' . implode(',', $shapes) . ']';
        }
        $parts = [];
        foreach ($data as $key => $value) {
            $parts[] = preg_replace('~\d+~', '0', (string) $key) . ':' . self::jsonShape($value);
        }
        $parts = array_unique($parts);
        sort($parts);
        return '{' . implode(',', $parts) . '}';
    }

    private function absolute(string $src, string $pageUrl): string
    {
        if (preg_match('~^[a-z][a-z0-9+.-]*:~i', $src)) {
            return $src;
        }
        $scheme = (string) (parse_url($pageUrl, PHP_URL_SCHEME) ?: 'https');
        if (str_starts_with($src, '//')) {
            return $scheme . ':' . $src;
        }
        $origin = $scheme . '://' . parse_url($pageUrl, PHP_URL_HOST) . (($port = parse_url($pageUrl, PHP_URL_PORT)) ? ':' . $port : '');
        if (str_starts_with($src, '/')) {
            return $origin . $src;
        }
        $directory = preg_replace('~/[^/]*$~', '/', (string) (parse_url($pageUrl, PHP_URL_PATH) ?: '/'));
        return $origin . $directory . $src;
    }

    private function item(string $kind, string $item, string $value, string $preview, string $host, string $path, string $url, string $markup): array
    {
        return [
            'kind' => $kind,
            'item' => $item,
            'item_key' => hash('sha256', $kind . '|' . $item),
            'value' => $value,
            'value_hash' => hash('sha256', $value),
            'preview' => mb_substr($preview, 0, $kind === self::KIND_HEADER ? self::HEADER_PREVIEW_LENGTH : self::PREVIEW_LENGTH),
            'host' => $host,
            'path' => $path,
            'url' => $url,
            'markup' => $markup,
        ];
    }

    private function add(array &$items, array $item): void
    {
        $items[$item['kind'] . '|' . $item['item_key']] = $item;
    }
}
