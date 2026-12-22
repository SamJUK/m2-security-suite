<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Service;

use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\ContentSignatures;
use SamJUK\SecurityCsp\Model\Config;
use SamJUK\SecurityCsp\Model\Hosts;

/**
 * Turns one parsed report into the origin it counts against (directive family + blocked host),
 * or null when it is noise. Severity: CRITICAL on a skimmer signature, HIGH for script, connect,
 * frame and form targets on a payment route, MEDIUM for those elsewhere, LOW for the rest.
 */
class OriginClassifier
{
    public const IGNORE_EXTENSION = 'extension';
    public const IGNORE_FOREIGN = 'foreign_document';
    public const IGNORE_HOST = 'ignored_host';
    public const IGNORE_INVALID = 'invalid';
    public const IGNORE_DATA = 'data_uri';

    private const EXTENSION_SCHEMES = [
        'chrome-extension', 'moz-extension', 'safari-extension', 'safari-web-extension',
        'ms-browser-extension', 'edge-extension', 'about',
    ];
    private const KEYWORDS = ['inline', 'eval', 'wasm-eval', 'self', 'data', 'blob'];
    private const URL_SCHEMES = ['http', 'https', 'ws', 'wss'];
    private const HIGH_FAMILIES = ['script-src', 'connect-src', 'frame-src', 'child-src', 'form-action'];
    private const DATA_NOISE_FAMILIES = ['img-src', 'font-src', 'media-src', 'style-src'];

    private ?string $lastIgnoreReason = null;

    public function __construct(
        private readonly Config $config,
        private readonly ContentSignatures $signatures
    ) {
    }

    /**
     * @param array{document_uri: string, blocked_uri: string, directive: string, source_file: string, line: ?int, sample: string, disposition: string} $report
     * @param string[] $storeHosts
     */
    public function classify(array $report, array $storeHosts): ?array
    {
        $this->lastIgnoreReason = null;

        $family = (string) preg_replace('~-(elem|attr)$~', '', strtolower($report['directive']));
        if (!preg_match('~^[a-z][a-z-]{2,39}$~', $family)) {
            return $this->ignore(self::IGNORE_INVALID);
        }

        $document = parse_url($report['document_uri']);
        $documentHost = strtolower((string) ($document['host'] ?? ''));
        if (!in_array(strtolower((string) ($document['scheme'] ?? '')), ['http', 'https'], true)
            || !in_array($documentHost, $storeHosts, true)
        ) {
            return $this->ignore(self::IGNORE_FOREIGN);
        }

        $sourceScheme = strtolower((string) parse_url($report['source_file'], PHP_URL_SCHEME));
        if (in_array($sourceScheme, self::EXTENSION_SCHEMES, true)) {
            return $this->ignore(self::IGNORE_EXTENSION);
        }

        $blockedHost = $this->blockedHost($report['blocked_uri'], $family);
        if ($blockedHost === null) {
            return null;
        }
        if (Hosts::match($blockedHost, $this->config->getIgnoredHosts()) !== null) {
            return $this->ignore(self::IGNORE_HOST);
        }

        $path = trim((string) ($document['path'] ?? ''), '/');
        $isPayment = $this->config->isPaymentPath($path);
        $hits = $this->signatureHits($report, $blockedHost);

        return [
            'origin_key' => hash('sha256', $family . '|' . $blockedHost),
            'directive' => $family,
            'blocked_host' => $blockedHost,
            'route' => Hosts::route($path),
            'is_payment' => $isPayment,
            'severity' => $this->severity($family, $isPayment, $hits),
            'signature_hits' => $hits,
            'document_uri' => Hosts::withoutQuery($report['document_uri']),
            'blocked_uri' => in_array($blockedHost, self::KEYWORDS, true) ? $blockedHost : Hosts::withoutQuery($report['blocked_uri']),
            'blocked_path' => in_array($blockedHost, self::KEYWORDS, true) ? '' : (string) parse_url($report['blocked_uri'], PHP_URL_PATH),
            'source_file' => Hosts::withoutQuery($report['source_file']),
            'sample' => mb_substr($report['sample'], 0, 255),
            'line' => $report['line'],
            'disposition' => mb_substr($report['disposition'], 0, 16),
        ];
    }

    public function getLastIgnoreReason(): ?string
    {
        return $this->lastIgnoreReason;
    }

    public static function isKeyword(string $blockedHost): bool
    {
        return in_array($blockedHost, self::KEYWORDS, true);
    }

    private function blockedHost(string $blockedUri, string $family): ?string
    {
        $blocked = strtolower($blockedUri);
        if ($blocked === '' || $blocked === 'inline') {
            return 'inline';
        }
        if (in_array($blocked, self::KEYWORDS, true)) {
            return $blocked;
        }
        if (str_starts_with($blocked, 'trusted-types')) {
            return 'trusted-types';
        }

        $scheme = strtolower((string) parse_url($blocked, PHP_URL_SCHEME));
        if (in_array($scheme, ['data', 'blob'], true)) {
            return $scheme === 'data' && in_array($family, self::DATA_NOISE_FAMILIES, true)
                ? $this->ignore(self::IGNORE_DATA)
                : $scheme;
        }
        if (in_array($scheme, self::EXTENSION_SCHEMES, true)) {
            return $this->ignore(self::IGNORE_EXTENSION);
        }
        $host = strtolower((string) parse_url($blocked, PHP_URL_HOST));
        if (!in_array($scheme, self::URL_SCHEMES, true) || $host === '') {
            return $this->ignore(self::IGNORE_INVALID);
        }
        return $host;
    }

    /**
     * @return string[]
     */
    private function signatureHits(array $report, string $blockedHost): array
    {
        $hits = [];
        $domains = $this->config->getSkimmerDomains();
        $sourceHost = strtolower((string) parse_url($report['source_file'], PHP_URL_HOST));
        foreach (array_filter([$blockedHost, $sourceHost]) as $host) {
            if ($domain = Hosts::match($host, $domains)) {
                $hits[] = 'skimmer_domain:' . $domain;
            }
        }
        $text = implode("\n", [$report['sample'], $report['source_file'], $report['blocked_uri']]);
        foreach (array_keys($this->signatures->scan($text)) as $id) {
            $hits[] = $id;
        }
        return array_values(array_unique($hits));
    }

    private function severity(string $family, bool $isPayment, array $hits): string
    {
        if ($hits) {
            return Severity::CRITICAL;
        }
        if (in_array($family, self::HIGH_FAMILIES, true)) {
            return $isPayment ? Severity::HIGH : Severity::MEDIUM;
        }
        return Severity::LOW;
    }

    private function ignore(string $reason): mixed
    {
        $this->lastIgnoreReason = $reason;
        return null;
    }
}
