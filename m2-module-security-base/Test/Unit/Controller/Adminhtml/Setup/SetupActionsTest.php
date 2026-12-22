<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Test\Unit\Controller\Adminhtml\Setup;

use Magento\Backend\App\Action\Context;
use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\App\Request\Http;
use Magento\Framework\App\Response\RedirectInterface;
use Magento\Framework\Controller\Result\Raw;
use Magento\Framework\Controller\Result\RawFactory;
use Magento\Framework\Controller\Result\Redirect;
use Magento\Framework\Controller\Result\RedirectFactory;
use Magento\Framework\HTTP\PhpEnvironment\Response;
use Magento\Framework\Message\ManagerInterface;
use Magento\Framework\UrlInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Controller\Adminhtml\Setup\Download;
use SamJUK\SecurityBase\Controller\Adminhtml\Setup\Send;
use SamJUK\SecurityBase\Service\Alert\ChannelPool;
use SamJUK\SecurityBase\Service\Alert\TestDelivery;
use SamJUK\SecurityBase\Service\SelfWatch\Operations;
use SamJUK\SecurityBase\Test\Unit\Fake\FakeChannel;

class SetupActionsTest extends TestCase
{
    public function testDownloadReturnsPrivateJsonAttachment(): void
    {
        $data = ['schema' => 1, 'alerts' => ['email' => ['failed' => 0, 'last_sent' => null]]];
        $report = $this->createStub(Operations::class);
        $report->method('report')->willReturn($data);
        $factory = $this->createStub(RawFactory::class);
        $factory->method('create')->willReturn(new Raw());
        $action = new Download($this->createStub(Context::class), $factory, $report);

        $response = new Response();
        $response->setHeader('Cache-Control', 'public');
        $action->execute()->renderResult($response);

        self::assertInstanceOf(HttpPostActionInterface::class, $action);
        self::assertSame('SamJUK_SecurityBase::diagnostics', Download::ADMIN_RESOURCE);
        self::assertSame(200, $response->getHttpResponseCode());
        self::assertSame('application/json', $response->getHeader('Content-Type')->getFieldValue());
        self::assertEqualsCanonicalizing(['private', 'no-store'], explode(', ', $response->getHeader('Cache-Control')->getFieldValue()));
        self::assertSame('attachment; filename="security-suite.json"', $response->getHeader('Content-Disposition')->getFieldValue());
        self::assertSame($data, json_decode($response->getContent(), true, flags: JSON_THROW_ON_ERROR));
    }

    public static function submissions(): iterable
    {
        yield 'saved destination' => ['email', false, 'Test alert sent. Check receipt at the destination.'];
        yield 'failed transport' => ['email', true, 'Test delivery failed. Check the channel settings and try again.'];
        $invalid = 'Choose an enabled channel with a configured destination.';
        yield 'disabled' => ['slack', false, $invalid];
        yield 'external channel' => ['custom', false, $invalid];
        yield 'missing' => [null, false, $invalid];
        yield 'array' => [['email'], false, $invalid];
    }

    #[DataProvider('submissions')]
    public function testSendReturnsToSetupWithTheDeliveryOutcome(mixed $code, bool $failed, string $message): void
    {
        $email = new FakeChannel('email', 'CRITICAL');
        $slack = new FakeChannel('slack', enabled: false);
        $custom = new FakeChannel('custom');
        if ($failed) {
            $email->failWith = new \RuntimeException('Transport rejected private@example.test');
        }
        $request = $this->createMock(Http::class);
        $request->method('getPostValue')->with('channel')->willReturn($code);
        $success = $code === 'email' && !$failed;
        $messages = $this->createMock(ManagerInterface::class);
        $messages->expects(self::once())->method($success ? 'addSuccessMessage' : 'addErrorMessage')->with(__($message));
        $messages->expects(self::never())->method($success ? 'addErrorMessage' : 'addSuccessMessage');

        $builder = $this->createStub(UrlInterface::class);
        $builder->method('getUrl')->willReturnCallback(static fn ($path) => 'https://example.test/' . $path);
        $factory = $this->createStub(RedirectFactory::class);
        $factory->method('create')->willReturn(new Redirect($this->createStub(RedirectInterface::class), $builder));
        $context = $this->createStub(Context::class);
        $context->method('getResultRedirectFactory')->willReturn($factory);
        $context->method('getRequest')->willReturn($request);
        $context->method('getMessageManager')->willReturn($messages);
        $action = new Send($context, new TestDelivery(new ChannelPool([$email, $slack, $custom])));
        $response = new Response();
        $action->execute()->renderResult($response);

        self::assertInstanceOf(HttpPostActionInterface::class, $action);
        self::assertSame('SamJUK_SecurityBase::test_alert', Send::ADMIN_RESOURCE);
        self::assertSame(302, $response->getHttpResponseCode());
        self::assertSame('https://example.test/samjuk_security/setup/index', $response->getHeader('Location')->getFieldValue());
        self::assertSame([], $slack->sent);
        self::assertSame([], $custom->sent);
        self::assertSame($success ? ['alert.test'] : [], array_column($email->sent, 'event_type'));
    }
}
