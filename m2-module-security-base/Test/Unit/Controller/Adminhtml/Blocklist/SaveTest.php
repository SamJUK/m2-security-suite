<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Controller\Adminhtml\Blocklist;

use Magento\Backend\App\Action\Context;
use Magento\Backend\Model\View\Result\RedirectFactory;
use Magento\Backend\Model\View\Result\Redirect;
use Magento\Framework\App\Request\DataPersistorInterface;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\Message\ManagerInterface;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Api\BlocklistRepositoryInterface;
use SamJUK\SecurityBase\Api\Data\BlocklistEntryInterface;
use SamJUK\SecurityBase\Api\Data\BlocklistEntryInterfaceFactory;
use SamJUK\SecurityBase\Controller\Adminhtml\Blocklist\Save;
use SamJUK\SecurityBase\Service\Allowlist;

class SaveTest extends TestCase
{
    private Save $controller;
    private MockObject $blocklistRepository;
    private MockObject $entryFactory;
    private MockObject $dataPersistor;
    private MockObject $request;
    private MockObject $messageManager;
    private MockObject $redirect;
    private MockObject $allowlist;

    protected function setUp(): void
    {
        $this->blocklistRepository = $this->createMock(BlocklistRepositoryInterface::class);
        $this->entryFactory = $this->createMock(BlocklistEntryInterfaceFactory::class);
        $this->dataPersistor = $this->createMock(DataPersistorInterface::class);
        $this->allowlist = $this->createMock(Allowlist::class);
        $this->request = $this->createMock(HttpRequest::class);
        $this->messageManager = $this->createMock(ManagerInterface::class);

        $this->redirect = $this->createMock(Redirect::class);
        $this->redirect->method('setPath')->willReturnSelf();

        $redirectFactory = $this->createMock(RedirectFactory::class);
        $redirectFactory->method('create')->willReturn($this->redirect);

        $context = $this->createMock(Context::class);
        $context->method('getRequest')->willReturn($this->request);
        $context->method('getMessageManager')->willReturn($this->messageManager);
        $context->method('getResultRedirectFactory')->willReturn($redirectFactory);

        $this->controller = new Save(
            $context,
            $this->blocklistRepository,
            $this->entryFactory,
            $this->dataPersistor,
            $this->allowlist
        );
    }

    public function testSaveNewEntryWithValidData(): void
    {
        $postData = [
            'type' => 'IP',
            'value' => '203.0.113.1',
            'reason' => 'Test block',
            'is_active' => '1',
            'expires_at' => '',
        ];

        $this->request->method('getPostValue')->willReturn($postData);
        $this->request->method('getParam')->willReturn(null);

        $entry = $this->createMock(BlocklistEntryInterface::class);
        $entry->expects($this->once())->method('setType')->with('IP')->willReturnSelf();
        $entry->expects($this->once())->method('setValue')->with('203.0.113.1')->willReturnSelf();
        $entry->expects($this->once())->method('setReason')->with('Test block')->willReturnSelf();
        $entry->expects($this->once())->method('setIsActive')->with(true)->willReturnSelf();
        $entry->expects($this->once())->method('setExpiresAt')->with(null)->willReturnSelf();
        $entry->expects($this->once())->method('setSourceModule')->with('admin')->willReturnSelf();

        $this->entryFactory->expects($this->once())->method('create')->willReturn($entry);
        $this->blocklistRepository->expects($this->once())->method('save')->with($entry);

        $this->messageManager->expects($this->once())->method('addSuccessMessage')
            ->with(__('The blocklist entry has been saved.'));

        $this->dataPersistor->expects($this->once())->method('clear')->with('security_blocklist');

        $result = $this->controller->execute();
        $this->assertSame($this->redirect, $result);
    }

    public function testSaveExistingEntry(): void
    {
        $postData = [
            'blocklist_id' => '5',
            'type' => 'USER_AGENT',
            'value' => 'BadBot/1.0',
            'reason' => 'Updated reason',
            'is_active' => '0',
            'expires_at' => '2025-12-31 23:59:59',
        ];

        $this->request->method('getPostValue')->willReturn($postData);
        $this->request->method('getParam')->willReturn(null);

        $entry = $this->createMock(BlocklistEntryInterface::class);
        $entry->expects($this->once())->method('setType')->with('USER_AGENT')->willReturnSelf();
        $entry->expects($this->once())->method('setValue')->with('BadBot/1.0')->willReturnSelf();
        $entry->expects($this->once())->method('setIsActive')->with(false)->willReturnSelf();
        $entry->expects($this->once())->method('setExpiresAt')->with('2025-12-31 23:59:59')->willReturnSelf();
        $entry->expects($this->never())->method('setSourceModule');

        $this->blocklistRepository->expects($this->once())->method('getById')->with(5)->willReturn($entry);
        $this->blocklistRepository->expects($this->once())->method('save')->with($entry);

        $this->messageManager->expects($this->once())->method('addSuccessMessage');

        $result = $this->controller->execute();
        $this->assertSame($this->redirect, $result);
    }

    public function testSaveWithEmptyPostData(): void
    {
        $this->request->method('getPostValue')->willReturn([]);

        $this->blocklistRepository->expects($this->never())->method('save');

        $result = $this->controller->execute();
        $this->assertSame($this->redirect, $result);
    }

    public function testSaveWithException(): void
    {
        $postData = [
            'type' => 'IP',
            'value' => '203.0.113.2',
            'is_active' => '1',
        ];

        $this->request->method('getPostValue')->willReturn($postData);
        $this->request->method('getParam')->willReturn(null);

        $entry = $this->createMock(BlocklistEntryInterface::class);
        $entry->method('setType')->willReturnSelf();
        $entry->method('setValue')->willReturnSelf();
        $entry->method('setReason')->willReturnSelf();
        $entry->method('setIsActive')->willReturnSelf();
        $entry->method('setExpiresAt')->willReturnSelf();
        $entry->method('setSourceModule')->willReturnSelf();

        $this->entryFactory->method('create')->willReturn($entry);
        $this->blocklistRepository->method('save')
            ->willThrowException(new \Exception('Duplicate entry'));

        $this->messageManager->expects($this->once())->method('addErrorMessage');
        $this->dataPersistor->expects($this->once())->method('set')
            ->with('security_blocklist', $postData);

        $result = $this->controller->execute();
        $this->assertSame($this->redirect, $result);
    }

    public function testSaveCanonicalisesIpv6(): void
    {
        $this->request->method('getPostValue')->willReturn(['type' => 'ip', 'value' => '2001:DB8:0:0::1', 'is_active' => '1']);
        $this->request->method('getParam')->willReturn(null);

        $entry = $this->createMock(BlocklistEntryInterface::class);
        $entry->expects($this->once())->method('setType')->with('IP')->willReturnSelf();
        $entry->expects($this->once())->method('setValue')->with('2001:db8::1')->willReturnSelf();
        $this->entryFactory->method('create')->willReturn($entry);
        $this->blocklistRepository->expects($this->once())->method('save');

        $this->controller->execute();
    }

    public function testSaveRefusesAllowlistedAddress(): void
    {
        $this->request->method('getPostValue')->willReturn(['type' => 'IP', 'value' => '127.0.0.1', 'is_active' => '1']);
        $this->request->method('getParam')->willReturn(null);
        $this->allowlist->method('staticMatch')->with('127.0.0.1')->willReturn(Allowlist::REASON_RESERVED);
        $this->entryFactory->method('create')->willReturn($this->createMock(BlocklistEntryInterface::class));

        $this->blocklistRepository->expects($this->never())->method('save');
        $this->messageManager->expects($this->once())->method('addErrorMessage');

        $this->controller->execute();
    }

    public function testSaveRefusesInvalidIp(): void
    {
        $this->request->method('getPostValue')->willReturn(['type' => 'IP', 'value' => 'not-an-ip', 'is_active' => '1']);
        $this->request->method('getParam')->willReturn(null);
        $this->entryFactory->method('create')->willReturn($this->createMock(BlocklistEntryInterface::class));

        $this->blocklistRepository->expects($this->never())->method('save');
        $this->messageManager->expects($this->once())->method('addErrorMessage');

        $this->controller->execute();
    }
}
