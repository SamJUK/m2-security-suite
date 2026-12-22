<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Controller\Adminhtml\Audit\Drift;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use Magento\Framework\Exception\LocalizedException;
use SamJUK\SecurityAudit\Service\ActorResolver;
use SamJUK\SecurityAudit\Service\Auditor;

class Acknowledge extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityAudit::acknowledge';

    public function __construct(
        Context $context,
        private readonly Auditor $auditor,
        private readonly ActorResolver $actorResolver
    ) {
        parent::__construct($context);
    }

    public function execute(): Redirect
    {
        $driftId = (int) $this->getRequest()->getParam('drift_id');
        $redirect = $this->resultRedirectFactory->create()->setPath('*/*/view', ['drift_id' => $driftId]);

        $user = $this->_auth->getUser();
        $actor = [
            'admin_id' => $user ? (int) $user->getId() : null,
            'username' => $user ? (string) $user->getUserName() : null,
        ] + $this->actorResolver->resolve();
        $actor['via'] = ActorResolver::VIA_ADMIN;

        try {
            $closed = $this->auditor->acknowledge($driftId, (string) $this->getRequest()->getParam('note'), $actor);
            $this->messageManager->addSuccessMessage(
                __('Acknowledged. %1 open drift(s) closed and the snapshot now matches the database.', $closed)
            );
        } catch (LocalizedException $e) {
            $this->messageManager->addErrorMessage($e->getMessage());
        }

        return $redirect;
    }
}
