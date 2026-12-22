<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Block\Adminhtml\Drift;

use Magento\Backend\Block\Template;
use Magento\Backend\Block\Template\Context;
use SamJUK\SecurityAudit\Service\DriftStore;
use SamJUK\SecurityAudit\Service\Registry;

class View extends Template
{
    protected $_template = 'SamJUK_SecurityAudit::drift/view.phtml';

    private ?array $drift = null;

    public function __construct(
        Context $context,
        private readonly DriftStore $drifts,
        private readonly Registry $registry,
        array $data = []
    ) {
        parent::__construct($context, $data);
    }

    public function getDrift(): ?array
    {
        return $this->drift ??= $this->drifts->get((int) $this->getRequest()->getParam('drift_id'));
    }

    public function describe(): string
    {
        $drift = $this->getDrift();
        try {
            return $this->registry->get((string) $drift['entity_type'])
                ->describe($drift['snapshot_after'] ?? $drift['snapshot_before'] ?? []);
        } catch (\InvalidArgumentException) {
            return $drift['entity_type'] . ' ' . $drift['entity_id'];
        }
    }

    /**
     * @return array<string, array{before: string, after: string}>
     */
    public function getDiffRows(): array
    {
        $rows = [];
        foreach ($this->getDrift()['diff'] ?? [] as $key => $change) {
            $rows[$key] = match (true) {
                array_key_exists('before', $change) || array_key_exists('after', $change) => [
                    'before' => self::format($change['before'] ?? null),
                    'after' => self::format($change['after'] ?? null),
                ],
                isset($change['added']) || isset($change['removed']) => [
                    'before' => '- ' . implode("\n- ", $change['removed'] ?? []),
                    'after' => '+ ' . implode("\n+ ", $change['added'] ?? []),
                ],
                default => ['before' => self::format($change), 'after' => ''],
            };
        }
        return $rows;
    }

    public function canAcknowledge(): bool
    {
        return ($this->getDrift()['status'] ?? null) === DriftStore::STATUS_OPEN
            && $this->_authorization->isAllowed('SamJUK_SecurityAudit::acknowledge');
    }

    public function getAcknowledgeUrl(): string
    {
        return $this->getUrl('samjuk_security/audit_drift/acknowledge', ['drift_id' => (int) $this->getDrift()['drift_id']]);
    }

    public function getBackUrl(): string
    {
        return $this->getUrl('samjuk_security/audit_drift/index');
    }

    public static function format(mixed $value): string
    {
        return match (true) {
            $value === null => '(none)',
            is_array($value) => (string) json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            default => (string) $value,
        };
    }
}
