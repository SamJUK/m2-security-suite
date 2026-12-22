<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityIntegrity\Block\Adminhtml\Drift;

use Magento\Backend\Block\Template;
use Magento\Backend\Block\Template\Context;
use SamJUK\SecurityIntegrity\Service\DriftStore;

class View extends Template
{
    protected $_template = 'SamJUK_SecurityIntegrity::drift/view.phtml';

    private ?array $drift = null;

    public function __construct(
        Context $context,
        private readonly DriftStore $drifts,
        array $data = []
    ) {
        parent::__construct($context, $data);
    }

    public function getDrift(): ?array
    {
        return $this->drift ??= $this->drifts->get((int) $this->getRequest()->getParam('drift_id'));
    }

    public function getDetailJson(): string
    {
        return (string) json_encode(
            $this->getDrift()['detail'] ?? [],
            JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE
        );
    }

    public function getAcknowledgeHelp(): string
    {
        return match ($this->getDrift()['source'] ?? null) {
            DriftStore::SOURCE_MANIFEST => (string) __('Acknowledging makes the file as it is now the baseline and closes every open drift for this path. It is refused if the file has changed again since this drift was recorded.'),
            DriftStore::SOURCE_TRIPWIRE => (string) __('Acknowledging marks this path as known. The tripwire stops raising it until the file changes. Delete the file instead if you do not recognise it.'),
            default => (string) __('Acknowledging stops this exact finding being raised again. A different version or file raises a new one.'),
        };
    }

    public function canAcknowledge(): bool
    {
        return ($this->getDrift()['status'] ?? null) === DriftStore::STATUS_OPEN
            && $this->_authorization->isAllowed('SamJUK_SecurityIntegrity::acknowledge');
    }

    public function getAcknowledgeUrl(): string
    {
        return $this->getUrl('samjuk_security/integrity_drift/acknowledge', ['drift_id' => (int) $this->getDrift()['drift_id']]);
    }

    public function getBackUrl(): string
    {
        return $this->getUrl('samjuk_security/integrity_drift/index');
    }
}
