<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Service;

use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityCsp\Model\Config;
use SamJUK\SecurityCsp\Model\ResourceModel\Origin;
use SamJUK\SecurityCsp\Model\ResourceModel\Script;

/**
 * One alert per directive and blocked host, not per page. An origin quiet for the window alerts
 * again; one that turns more severe (reported on a payment route, or matching a signature)
 * escalates once.
 */
class ViolationIngestService
{
    public const EVENT_NEW_ORIGIN = 'csp.violation.new_origin';
    public const EVENT_ESCALATED = 'csp.violation.escalated';
    public const EVENT_ALERT_CAP = 'csp.violation.alert_cap';

    private const SAMPLE_EVERY_SECONDS = 3600;

    public function __construct(
        private readonly Config $config,
        private readonly OriginClassifier $classifier,
        private readonly StoreHosts $storeHosts,
        private readonly Origin $origins,
        private readonly Script $scripts,
        private readonly Throttle $throttle,
        private readonly SecurityEventService $events,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * @param array<int, array> $reports from ReportParser
     * @return array{accepted: int, ignored: int, alerted: int}
     */
    public function ingest(array $reports): array
    {
        $stats = ['accepted' => 0, 'ignored' => 0, 'alerted' => 0];
        foreach ($reports as $report) {
            $origin = $this->classifier->classify($report, $this->storeHosts->get());
            if ($origin === null) {
                $stats['ignored']++;
                continue;
            }
            $stats['accepted']++;
            try {
                $stats['alerted'] += $this->record($origin) ? 1 : 0;
            } catch (\Throwable $e) {
                $this->logger->warning('[SecurityCsp] Could not record CSP report: ' . $e->getMessage());
            }
        }
        return $stats;
    }

    private function record(array $origin): bool
    {
        $row = $this->origins->findByKey($origin['origin_key']);
        $originId = $row === null ? $this->origins->insertOrigin($origin) : null;
        if ($row === null && $originId === null) {
            $row = $this->origins->findByKey($origin['origin_key']);
        }

        $event = null;
        if ($row === null) {
            $event = self::EVENT_NEW_ORIGIN;
        } else {
            $originId = (int) $row['origin_id'];
            $rearm = strtotime($row['last_seen'] . ' UTC') < time() - $this->config->getNewOriginDays() * 86400;
            $this->origins->touch($originId, $origin, $rearm);
            if ($rearm) {
                $event = self::EVENT_NEW_ORIGIN;
            } elseif (Severity::getWeight($origin['severity']) > Severity::getWeight((string) $row['severity'])) {
                $event = self::EVENT_ESCALATED;
            }
        }

        if ($this->throttle->claim('sample:' . $origin['origin_key'], self::SAMPLE_EVERY_SECONDS)) {
            $this->origins->addSample((int) $originId, $origin);
        }
        if ($origin['directive'] === 'script-src' && $origin['is_payment'] && !OriginClassifier::isKeyword($origin['blocked_host'])) {
            $this->scripts->recordFromReport($origin['route'], $origin['blocked_host'], $origin['blocked_path']);
        }

        if ($event === null || !$this->withinAlertCap($origin['severity'])) {
            return false;
        }
        $this->origins->markAlerted((int) $originId, $origin);
        $this->alert($event, $origin, (int) ($row['report_count'] ?? 0) + 1);
        return true;
    }

    private function withinAlertCap(string $severity): bool
    {
        if ($severity === Severity::CRITICAL) {
            return true;
        }
        $cap = $this->config->getAlertsPerHour();
        $count = $this->throttle->incrementHour('alerts');
        if ($count <= $cap) {
            return true;
        }
        if ($count === $cap + 1) {
            $this->events->high(
                self::EVENT_ALERT_CAP,
                Config::MODULE,
                sprintf('More than %d new CSP origins this hour; further non-critical origins are recorded without an event until the hour ends', $cap),
                null,
                null,
                ['cap' => $cap]
            );
        }
        return false;
    }

    private function alert(string $eventType, array $origin, int $reportCount): void
    {
        $verb = $eventType === self::EVENT_ESCALATED ? 'escalated to ' . $origin['severity'] : 'new';
        $this->events->createEvent(
            $eventType,
            $origin['severity'],
            Config::MODULE,
            sprintf(
                'CSP %s blocked %s on %s (%s)%s',
                $origin['directive'],
                $origin['blocked_uri'],
                $origin['route'],
                $verb,
                $origin['signature_hits'] ? ', matches ' . implode(', ', $origin['signature_hits']) : ''
            ),
            'csp_origin',
            $origin['directive'] . ' ' . $origin['blocked_host'],
            [
                'directive' => $origin['directive'],
                'blocked_host' => $origin['blocked_host'],
                'blocked_uri' => $origin['blocked_uri'],
                'document_uri' => $origin['document_uri'],
                'source_file' => $origin['source_file'],
                'script_sample' => $origin['sample'],
                'payment_route' => $origin['is_payment'],
                'signature_hits' => $origin['signature_hits'],
                'report_count' => $reportCount,
            ]
        );
    }
}
