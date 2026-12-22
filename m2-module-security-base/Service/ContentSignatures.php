<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service;

/**
 * Skimmer and webshell markers in stored HTML, layout XML, email templates and rendered pages. No
 * Magento dependencies, so any module can run it on any string.
 */
class ContentSignatures
{
    public const CONTEXT_HTML = 'html';
    public const CONTEXT_EMAIL = 'email';

    public const PATTERNS = [
        'svg_onload' => '~<svg\b[^>]*\bonload\s*=~i',
        'onerror' => '~\bonerror\s*=~i',
        'atob' => '~\batob\s*\(~',
        'function_constructor' => '~(?<![\w$])Function\s*\(~',
        'eval' => '~(?<![\w$])eval\s*\(~',
        'from_char_code' => '~String\s*\.\s*fromCharCode~',
        'websocket' => '~wss://|\bnew\s+WebSocket\s*\(~i',
        'webrtc' => '~RTCPeerConnection~',
        'stripe_secret_key' => '~\bsk_live_~',
        'document_write' => '~\bdocument\s*\.\s*write(?:ln)?\s*\(~',
        'unescape' => '~(?<![\w$])unescape\s*\(~',
        'hex_escapes' => '~(?:\\\\x[0-9a-f]{2}){8,}~i',
        'php_tag' => '~<\?(?:php\b|=)~i',
        'media_php_url' => '~/media/[^\s"\'<>()]*\.ph(?:p\d?|tml|ar)\b~i',
    ];
    public const EMAIL_PATTERNS = [
        'email_filter_directive' => '~\{\{\s*(?:var|block)\s[^}]*?(?:getTemplateFilter|\bfilter\s*\()~i',
    ];

    private const SCRIPT_TAG = '~<script\b[^>]*>~i';
    private const IFRAME_TAG = '~<iframe\b[^>]*>~i';
    private const SRC_ATTRIBUTE = '~(?<![\w-])src\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s>]+))~i';
    private const RASTER_DATA_URI = '~data:image/(?:png|jpe?g|gif|webp|avif);base64,[A-Za-z0-9+/=\s]+~i';
    private const BASE64_BLOB = '~[A-Za-z0-9+/]{201,}={0,2}~';
    private const MATCH_LENGTH = 120;

    /**
     * Entity-encoded markup (&lt;script in layout XML arguments) is scanned decoded as well.
     *
     * @param string[] $trustedHosts hosts (and their subdomains) a script or iframe may load from
     * @return array<string, string> signature id => first match
     */
    public function scan(string $content, array $trustedHosts = [], string $context = self::CONTEXT_HTML): array
    {
        $hits = [];
        $decoded = html_entity_decode($content, ENT_QUOTES | ENT_HTML5);
        foreach (array_unique([$content, $decoded]) as $variant) {
            $hits += $this->scanVariant($variant, array_map('strtolower', $trustedHosts), $context);
        }
        ksort($hits);
        return $hits;
    }

    /**
     * @return string[]
     */
    public static function ids(): array
    {
        $ids = array_merge(array_keys(self::PATTERNS), array_keys(self::EMAIL_PATTERNS), ['external_script', 'iframe', 'base64_blob']);
        sort($ids);
        return $ids;
    }

    private function scanVariant(string $content, array $trustedHosts, string $context): array
    {
        if ($content === '') {
            return [];
        }
        $patterns = $context === self::CONTEXT_EMAIL ? self::PATTERNS + self::EMAIL_PATTERNS : self::PATTERNS;

        $hits = [];
        foreach ($patterns as $id => $pattern) {
            if (preg_match($pattern, $content, $match)) {
                $hits[$id] = self::clip($match[0]);
            }
        }
        if ($source = $this->untrustedSource(self::SCRIPT_TAG, $content, $trustedHosts, false)) {
            $hits['external_script'] = $source;
        }
        if ($source = $this->untrustedSource(self::IFRAME_TAG, $content, $trustedHosts, true)) {
            $hits['iframe'] = $source;
        }
        $withoutImages = (string) preg_replace(self::RASTER_DATA_URI, '', $content);
        if (preg_match(self::BASE64_BLOB, $withoutImages, $match)) {
            $hits['base64_blob'] = self::clip($match[0]);
        }
        return $hits;
    }

    /**
     * Relative URLs and Magento directives ({{media url=...}}) are same-origin. data:, blob: and
     * javascript: sources are never trusted.
     */
    private function untrustedSource(string $tagPattern, string $content, array $trustedHosts, bool $requireSrc): ?string
    {
        preg_match_all($tagPattern, $content, $tags);
        foreach ($tags[0] as $tag) {
            if (!preg_match(self::SRC_ATTRIBUTE, $tag, $src)) {
                if ($requireSrc) {
                    return self::clip($tag);
                }
                continue;
            }
            $url = trim(html_entity_decode($src[1] . ($src[2] ?? '') . ($src[3] ?? '')));
            if ($url === '' || str_starts_with($url, '{{')) {
                continue;
            }
            $scheme = strtolower((string) parse_url($url, PHP_URL_SCHEME));
            if (in_array($scheme, ['data', 'blob', 'javascript'], true)) {
                return self::clip($url);
            }
            $host = strtolower((string) parse_url($url, PHP_URL_HOST));
            if ($host === '' && !str_starts_with($url, '//') && $scheme === '') {
                continue;
            }
            if (!self::isTrusted($host, $trustedHosts)) {
                return self::clip($url);
            }
        }
        return null;
    }

    private static function isTrusted(string $host, array $trustedHosts): bool
    {
        if ($host === '') {
            return false;
        }
        foreach ($trustedHosts as $trusted) {
            if ($host === $trusted || str_ends_with($host, '.' . $trusted)) {
                return true;
            }
        }
        return false;
    }

    private static function clip(string $match): string
    {
        return mb_substr($match, 0, self::MATCH_LENGTH);
    }
}
