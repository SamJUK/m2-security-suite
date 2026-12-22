<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Controller\Adminhtml\Csp;

use Magento\Backend\App\Action;
use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\Controller\Result\Redirect;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityCsp\Model\Config;
use SamJUK\SecurityCsp\Model\ResourceModel\Origin;

class Acknowledge extends Action implements HttpPostActionInterface
{
    public const ADMIN_RESOURCE = 'SamJUK_SecurityCsp::acknowledge';
    public const EVENT = 'csp.origin.acknowledged';

    public function __construct(
        Context $context,
        private readonly Origin $origins,
        private readonly SecurityEventService $events
    ) {
        parent::__construct($context);
    }

    public function execute(): Redirect
    {
        $user = (string) $this->_auth->getUser()?->getUserName();
        $row = $this->origins->acknowledge((int) $this->getRequest()->getParam('origin_id'), $user);
        if ($row === null) {
            $this->messageManager->addErrorMessage(__('That origin no longer exists.'));
        } else {
            $this->events->info(
                self::EVENT,
                Config::MODULE,
                sprintf('"%s" acknowledged CSP %s from %s', $user, $row['directive'], $row['blocked_host']),
                'csp_origin',
                $row['directive'] . ' ' . $row['blocked_host'],
                ['admin_user' => $user, 'report_count' => (int) $row['report_count'], 'severity' => $row['severity']]
            );
            $this->messageManager->addSuccessMessage(__('Acknowledged %1 from %2.', $row['directive'], $row['blocked_host']));
        }
        return $this->resultRedirectFactory->create()->setPath('*/*/index');
    }
}
