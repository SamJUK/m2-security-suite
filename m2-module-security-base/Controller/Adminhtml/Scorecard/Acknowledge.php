<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Controller\Adminhtml\Scorecard;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use SamJUK\SecurityBase\Cron\ScorecardAudit;
use SamJUK\SecurityBase\Service\Scorecard\Acknowledgements;
use SamJUK\SecurityBase\Service\Scorecard\HardeningAuditor;
use SamJUK\SecurityBase\Service\SecurityEventService;

class Acknowledge extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityBase::scorecard';

    public function __construct(
        Context $context,
        private readonly HardeningAuditor $auditor,
        private readonly Acknowledgements $acknowledgements,
        private readonly SecurityEventService $eventService
    ) {
        parent::__construct($context);
    }

    public function execute()
    {
        $checkId = (string) $this->getRequest()->getParam('check');
        $result = current(array_filter(
            $this->auditor->runAudit(),
            fn ($result) => $result['id'] === $checkId && $result['status'] !== HardeningAuditor::STATUS_PASS
        ));

        if ($result === false) {
            $this->messageManager->addErrorMessage(__('There is no open finding for that check.'));
            return $this->resultRedirectFactory->create()->setPath('*/*/index');
        }

        $user = (string) $this->_auth->getUser()?->getUserName();
        $this->acknowledgements->acknowledge($result, $user);
        $this->eventService->info(
            sprintf('scorecard.%s.acknowledged', $result['id']),
            ScorecardAudit::MODULE,
            sprintf('Admin "%s" acknowledged scorecard finding [%s] %s', $user, $result['check'], $result['message']),
            'scorecard_check',
            $result['id'],
            ['fingerprint' => $this->acknowledgements->fingerprint($result), 'admin_user' => $user]
        );
        $this->messageManager->addSuccessMessage(__('Acknowledged "%1" until the finding changes.', $result['check']));

        return $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}
