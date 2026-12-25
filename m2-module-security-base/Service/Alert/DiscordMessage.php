<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Alert;

use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\Severity;

class DiscordMessage
{
    private const TITLES = [
        'account.bruteforce.ip' => 'Repeated failed logins',
        'account.bruteforce.user' => 'Repeated failed logins for one account',
        'account.stuffing.ip' => 'Login attempts across multiple accounts',
        'account.stuffing.global' => 'Spike in failed logins',
        'account.takeover.suspect' => 'Possible account takeover',
        'alert.test' => 'Test alert',
        'alert.digest' => 'Suppressed alerts',
        'suite.config.changed' => 'Security settings changed',
        'integrity.tripwire.hit' => 'Executable file detected',
        'integrity.tripwire.unexpected' => 'Unexpected file detected',
        'integrity.file.drift_summary' => 'Monitored files changed',
    ];

    public static function endpoint(string $url): ?string
    {
        $pattern = '~\A((?i:https://(?:www\.)?discord(?:app)?\.com)/api/(?:v\d+/)?webhooks/\d+/[\w.-]+)'
            . '(?:/slack)?/?(\?[^#\s]*)?\z~';
        if (!preg_match($pattern, $url, $parts)) {
            return null;
        }

        // Native webhooks need an explicit confirmation for the queue to retry unsaved messages.
        $query = substr($parts[2] ?? '', 1);
        if (!preg_match('/(?:^|&)wait=/', $query)) {
            $query = ($query === '' ? '' : $query . '&') . 'wait=true';
        }
        return $parts[1] . '?' . $query;
    }

    public static function fromAttachment(array $attachment, Config $config): array
    {
        $fields = array_column($attachment['fields'], 'value', 'title');
        $project = $config->getDiscordProject();
        if ($project === '') {
            $project = parse_url($fields['Store'] ?? '', PHP_URL_HOST) ?: $config->getDiscordStoreHost();
        }
        $environment = $config->getDiscordEnvironment();
        $author = self::line($project, 80);
        if ($environment !== '') {
            $author .= ' · ' . self::line($environment, 40);
        }

        $type = explode('Security Alert: ', $attachment['title'], 2)[1] ?? $attachment['title'];
        $title = self::TITLES[$type] ?? ucfirst(str_replace(['.', '_', '-'], ' ', $type));
        $severity = $fields['Severity'];
        $module = ucfirst($fields['Module']);
        $message = strtr($attachment['text'], ['&amp;' => '&', '&lt;' => '<', '&gt;' => '>']);

        $description = self::line($message, 240);
        if ($type === 'integrity.file.scan' && str_contains($message, "\n")) {
            [$heading, $files] = explode("\n", $message, 2);
            [$title, $module] = explode(' · ', $heading, 2) + [1 => $module];
            $description = "```diff\n" . str_replace('`', '�', $files) . "\n```";
        }

        return [
            'allowed_mentions' => ['parse' => []],
            'embeds' => [[
                'author' => ['name' => $author],
                'title' => self::line($severity . ' · ' . $title, 120),
                'description' => $description,
                'color' => $severity === Severity::HIGH ? 0xf18b24 : hexdec(substr(Severity::getColour($severity), 1)),
                'footer' => ['text' => self::line($module, 48) . ' · ' . gmdate('H:i', $attachment['ts']) . ' UTC'],
            ]],
        ];
    }

    private static function line(string $text, int $limit): string
    {
        $text = trim((string) preg_replace('/[\s\p{Cc}]+/u', ' ', $text));
        $text = addcslashes($text, "\\`*_~|[]<>");
        return mb_strlen($text) > $limit ? mb_substr($text, 0, $limit - 1) . '…' : $text;
    }
}
