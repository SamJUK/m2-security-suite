<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Controller\Adminhtml\Allowlist;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\App\Request\DataPersistorInterface;
use SamJUK\SecurityBase\Model\AllowlistEntryFactory;
use SamJUK\SecurityBase\Model\AllowlistRepository;
use SamJUK\SecurityBase\Model\Text;

class Save extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityBase::blocklist_manage';

    public function __construct(
        Context $context,
        private readonly AllowlistRepository $repository,
        private readonly AllowlistEntryFactory $entryFactory,
        private readonly DataPersistorInterface $dataPersistor
    ) {
        parent::__construct($context);
    }

    public function execute()
    {
        $data = (array) $this->getRequest()->getPostValue();
        $redirect = $this->resultRedirectFactory->create();
        if (!$data) {
            return $redirect->setPath('*/*/index');
        }

        $id = (int) ($data['allowlist_id'] ?? 0);
        try {
            $entry = $id ? $this->repository->getById($id) : $this->entryFactory->create();
            $entry->setValue((string) ($data['value'] ?? ''));
            $entry->setReason(($data['reason'] ?? '') !== '' ? Text::fit((string) $data['reason'], 500) : null);
            $entry->setIsActive((bool) ($data['is_active'] ?? true));
            $this->repository->save($entry);

            $this->dataPersistor->clear('security_allowlist');
            $this->messageManager->addSuccessMessage(__('Allowlisted %1.', $entry->getValue()));

            return $this->getRequest()->getParam('back')
                ? $redirect->setPath('*/*/edit', ['allowlist_id' => $entry->getId()])
                : $redirect->setPath('*/*/index');
        } catch (\Exception $e) {
            $this->messageManager->addErrorMessage(__('Error saving entry: %1', $e->getMessage()));
            $this->dataPersistor->set('security_allowlist', $data);
            return $redirect->setPath('*/*/edit', $id ? ['allowlist_id' => $id] : []);
        }
    }
}
