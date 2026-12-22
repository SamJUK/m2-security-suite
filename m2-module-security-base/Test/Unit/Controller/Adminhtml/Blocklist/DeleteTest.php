<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Controller\Adminhtml\Blocklist;

use Magento\Backend\App\Action\Context;
use Magento\Backend\Model\View\Result\RedirectFactory;
use Magento\Backend\Model\View\Result\Redirect;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Message\ManagerInterface;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Api\BlocklistRepositoryInterface;
use SamJUK\SecurityBase\Controller\Adminhtml\Blocklist\Delete;

class DeleteTest extends TestCase
{
    private Delete $controller;
    private MockObject $blocklistRepository;
    private MockObject $request;
    private MockObject $messageManager;
    private MockObject $redirect;

    protected function setUp(): void
    {
        $this->blocklistRepository = $this->createMock(BlocklistRepositoryInterface::class);
        $this->request = $this->createMock(RequestInterface::class);
        $this->messageManager = $this->createMock(ManagerInterface::class);

        $this->redirect = $this->createMock(Redirect::class);
        $this->redirect->method('setPath')->willReturnSelf();

        $redirectFactory = $this->createMock(RedirectFactory::class);
        $redirectFactory->method('create')->willReturn($this->redirect);

        $context = $this->createMock(Context::class);
        $context->method('getRequest')->willReturn($this->request);
        $context->method('getMessageManager')->willReturn($this->messageManager);
        $context->method('getResultRedirectFactory')->willReturn($redirectFactory);

        $this->controller = new Delete(
            $context,
            $this->blocklistRepository
        );
    }

    public function testDeleteSuccess(): void
    {
        $this->request->method('getParam')
            ->with('blocklist_id')
            ->willReturn('7');

        $this->blocklistRepository->expects($this->once())
            ->method('deleteById')
            ->with(7);

        $this->messageManager->expects($this->once())
            ->method('addSuccessMessage')
            ->with(__('The blocklist entry has been deleted.'));

        $result = $this->controller->execute();
        $this->assertSame($this->redirect, $result);
    }

    public function testDeleteFailure(): void
    {
        $this->request->method('getParam')
            ->with('blocklist_id')
            ->willReturn('99');

        $this->blocklistRepository->expects($this->once())
            ->method('deleteById')
            ->with(99)
            ->willThrowException(new \Exception('No such entity'));

        $this->messageManager->expects($this->once())
            ->method('addErrorMessage');

        $result = $this->controller->execute();
        $this->assertSame($this->redirect, $result);
    }

    public function testDeleteWithNoId(): void
    {
        $this->request->method('getParam')
            ->with('blocklist_id')
            ->willReturn(null);

        $this->blocklistRepository->expects($this->never())
            ->method('deleteById');

        $result = $this->controller->execute();
        $this->assertSame($this->redirect, $result);
    }
}
