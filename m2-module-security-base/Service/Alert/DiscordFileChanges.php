<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Alert;

use SamJUK\SecurityBase\Model\Severity;

class DiscordFileChanges
{
    private const MARKERS = [
        'integrity.file.added' => '+',
        'integrity.file.changed' => '~',
        'integrity.file.removed' => '-',
    ];

    private ?array $primary = null;
    private ?int $firstDrift = null;
    private string $severity = Severity::INFO;
    private ?array $deploy = null;
    private array $composer = [];
    private array $lines = [];
    private int $count = 0;
    private int $rebaselined = 0;

    public function rebaselined(int $count): void
    {
        $this->rebaselined = $count;
    }

    public function recorded(string $path, string $kind, string $severity, int $driftId): void
    {
        // The manifest records the most severe files first, even if the audit event later fails.
        if ($this->firstDrift === null) {
            $this->firstDrift = $driftId;
            $this->severity = $severity;
        }
        $this->count++;
        if ($path === 'composer.lock' || $path === 'vendor/composer/installed.json') {
            $this->composer[$path] = true;
        }
        if (count($this->lines) >= 10) {
            return;
        }
        $marker = self::MARKERS['integrity.file.' . $kind] ?? '~';
        $path = preg_replace('/[\\p{Cc}\\p{Cf}\\x{2028}\\x{2029}`]/u', '�', $path) ?? '�';
        if (mb_strlen($path) > 160) {
            $path = mb_substr($path, 0, 79) . '…' . mb_substr($path, -80);
        }
        $this->lines[] = $marker . ' ' . $path;
    }

    public function collect(array $event): bool
    {
        if ($event['module'] !== 'integrity') {
            return false;
        }
        $type = $event['event_type'];
        if ($type === 'integrity.deploy.detected') {
            $this->deploy = $event;
            return true;
        }
        if ($type !== 'integrity.file.drift_summary' && !isset(self::MARKERS[$type])) {
            return false;
        }

        if (($event['entity_id'] ?? null) === (string) $this->firstDrift) {
            $this->primary = $event;
        }
        return true;
    }

    public function summary(): ?array
    {
        $auto = $this->rebaselined;
        if ($this->firstDrift === null) {
            // An unchanged Composer pair still raises the deploy event on every scan.
            if (!$auto || $this->deploy) {
                return $auto ? $this->deploy : null;
            }
            $fallback = EventSnapshot::synthetic(
                'integrity.deploy.detected',
                Severity::HIGH,
                sprintf('%d vendor/composer file(s) rebaselined automatically', $auto)
            );
            $fallback['module'] = 'integrity';
            return $fallback;
        }

        $event = $this->primary ?? EventSnapshot::synthetic('integrity.file.scan', $this->severity, '');
        $event['module'] = 'integrity';
        $event['entity_type'] = 'integrity_drift';
        $event['entity_id'] = (string) $this->firstDrift;
        $event['event_type'] = 'integrity.file.scan';
        $title = $this->count === 1 ? '1 file change' : $this->count . ' file changes';
        if ($auto) {
            $title .= ' · ' . $auto . ' rebaselined';
        } elseif ($this->deploy && count($this->composer) === 2) {
            $title .= ' · Possible deployment';
        }
        $lines = $this->lines;
        if ($this->count > count($lines)) {
            $lines[] = '+ ' . ($this->count - count($lines)) . ' more';
        }
        $event['message'] = $title . "\n" . implode("\n", $lines);
        return $event;
    }
}
