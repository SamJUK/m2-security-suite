<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Controller\Adminhtml\Blocklist;

use Magento\Backend\App\Action;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Request\DataPersistorInterface;
use SamJUK\SecurityBase\Api\BlocklistRepositoryInterface;
use SamJUK\SecurityBase\Api\Data\BlocklistEntryInterface;
use SamJUK\SecurityBase\Api\Data\BlocklistEntryInterfaceFactory;
use SamJUK\SecurityBase\Model\IpAddress;
use SamJUK\SecurityBase\Model\Text;
use SamJUK\SecurityBase\Service\Allowlist;

class Save extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityBase::blocklist_manage';

    public function __construct(
        Context $context,
        private readonly BlocklistRepositoryInterface $blocklistRepository,
        private readonly BlocklistEntryInterfaceFactory $entryFactory,
        private readonly DataPersistorInterface $dataPersistor,
        private readonly Allowlist $allowlist
    ) {
        parent::__construct($context);
    }

    public function execute()
    {
        $data = $this->getRequest()->getPostValue();
        $redirect = $this->resultRedirectFactory->create();

        if (empty($data)) {
            return $redirect->setPath('*/*/index');
        }

        $id = (int) ($data['blocklist_id'] ?? 0);

        try {
            if ($id) {
                $entry = $this->blocklistRepository->getById($id);
            } else {
                $entry = $this->entryFactory->create();
            }

            $type = strtoupper((string) ($data['type'] ?? ''));
            $entry->setType($type);
            $entry->setValue($this->normaliseValue($type, (string) ($data['value'] ?? '')));
            $entry->setReason(Text::fitNullable(isset($data['reason']) ? (string) $data['reason'] : null, 500));
            $entry->setIsActive((bool) ($data['is_active'] ?? true));
            $entry->setExpiresAt(!empty($data['expires_at']) ? $data['expires_at'] : null);

            if (!$id) {
                $entry->setSourceModule('admin');
            }

            $this->blocklistRepository->save($entry);
            $this->messageManager->addSuccessMessage(__('The blocklist entry has been saved.'));
            $this->dataPersistor->clear('security_blocklist');

            if ($this->getRequest()->getParam('back')) {
                return $redirect->setPath('*/*/edit', ['blocklist_id' => $entry->getBlocklistId()]);
            }

            return $redirect->setPath('*/*/index');
        } catch (\Exception $e) {
            $this->messageManager->addErrorMessage(__('Error saving entry: %1', $e->getMessage()));
            $this->dataPersistor->set('security_blocklist', $data);

            if ($id) {
                return $redirect->setPath('*/*/edit', ['blocklist_id' => $id]);
            }

            return $redirect->setPath('*/*/new');
        }
    }

    private function normaliseValue(string $type, string $value): string
    {
        if ($type !== BlocklistEntryInterface::TYPE_IP) {
            return $value;
        }

        $canonical = IpAddress::canonicaliseCidr($value);
        if ($canonical === null) {
            throw new \InvalidArgumentException((string) __('"%1" is not a valid IP address or CIDR.', $value));
        }

        $reason = $this->allowlist->staticMatch(explode('/', $canonical)[0]);
        if ($reason !== null) {
            throw new \InvalidArgumentException(
                (string) __('%1 is allowlisted (%2) and would never be blocked.', $canonical, $reason)
            );
        }

        return $canonical;
    }
}
