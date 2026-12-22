<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Test\Unit\Service;

use Magento\Quote\Api\CartRepositoryInterface;
use Magento\Quote\Model\Quote;
use Magento\Quote\Model\QuoteIdToMaskedQuoteIdInterface;
use Magento\Sales\Api\Data\OrderInterface;
use PHPUnit\Framework\TestCase;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityFraud\Model\ResourceModel\Attempt;
use SamJUK\SecurityFraud\Service\AttemptLog;
use SamJUK\SecurityFraud\Service\Identity;
use SamJUK\SecurityFraud\Service\RequestContext;

final class CheckoutLifecycleTest extends TestCase
{
    private array $rows = [];
    private array $quotes = [];
    private AttemptLog $log;
    private bool $storefront = true;

    protected function setUp(): void
    {
        $storage = $this->createStub(Attempt::class);
        $storage->method('insert')->willReturnCallback(function (array $row): int {
            $id = count($this->rows) + 1;
            $this->rows[$id] = $row;
            return $id;
        });
        $storage->method('updateById')->willReturnCallback(function (int $id, array $data): void {
            $this->rows[$id] = $data + $this->rows[$id];
        });
        $config = $this->createStub(Config::class);
        $config->method('getInstallSecret')->willReturn('test-only');
        $context = $this->createStub(RequestContext::class);
        $context->method('channel')->willReturn('rest');
        $context->method('ip')->willReturn('192.0.2.12');
        $context->method('isStorefront')->willReturnCallback(fn () => $this->storefront);
        $quotes = $this->createStub(CartRepositoryInterface::class);
        $quotes->method('get')->willReturnCallback(fn ($id) => $this->quotes[$id] ?? throw new \RuntimeException());
        $masks = $this->createStub(QuoteIdToMaskedQuoteIdInterface::class);
        $masks->method('execute')->willReturnCallback(static fn ($id) => $id === 7 ? 'masked' : throw new \RuntimeException());
        $this->log = new AttemptLog($storage, new Identity($config), $context, $quotes, $masks);
    }

    public function testInterleavedQuotesAndRetryKeepIndependentTerminalOutcomes(): void
    {
        $guest = $this->quote(7);
        $this->quote(8, 33);
        $this->log->begin(7, 'checkmo');
        $this->log->begin(8, 'card');
        $this->log->fail($guest, new \RuntimeException('private gateway detail'));
        $this->log->begin(7, 'retry');
        $this->log->placed($this->order(8, 'B'), null);
        $this->log->placed($this->order(7, 'A'), null);
        self::assertSame(['failed', 'placed', 'placed'], array_column($this->rows, 'outcome'));
        self::assertSame(['B', 'A'], array_column($this->rows, 'order_increment_id'));
        self::assertSame(['checkmo', 'card', 'retry'], array_column($this->rows, 'payment_method'));
        self::assertSame('RuntimeException', $this->rows[1]['failure_class']);
        self::assertSame('masked', $this->rows[1]['masked_id']);
        self::assertNull($this->rows[2]['masked_id']);
        self::assertSame(33, $this->rows[2]['customer_id']);
        self::assertSame(0.0, $this->rows[1]['grand_total']);
        self::assertSame('example.test', $this->rows[1]['email_domain']);
        self::assertNotEmpty($this->rows[1]['email_hash']);
        $json = json_encode($this->rows, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString('shopper@', $json);
        self::assertStringNotContainsString('private gateway detail', $json);
    }

    public function testUnavailableQuoteAndMaskDoNotLoseOrReuseBlockedAttempt(): void
    {
        $attempt = $this->log->begin(91, str_repeat('x', 80));
        $this->log->block($attempt, str_repeat('é', 250));
        self::assertNull($this->log->placed($this->order(91, 'unrelated'), null));
        self::assertNull($this->rows[1]['masked_id']);
        self::assertSame(64, strlen($this->rows[1]['payment_method']));
        self::assertSame(200, mb_strlen($this->rows[1]['failure_class']));
        self::assertSame('blocked', $this->rows[1]['outcome']);
        self::assertCount(1, $this->rows);
    }

    public function testDirectSubmissionIgnoresAdministrativeFailureAndRecordsStorefrontFailure(): void
    {
        $quote = $this->quote(7);
        $this->storefront = false;
        self::assertNull($this->log->fail($quote, null));
        self::assertSame([], $this->rows);
        $this->storefront = true;
        $this->log->fail($quote, null);
        self::assertSame('failed', $this->rows[1]['outcome']);
        self::assertSame('unknown', $this->rows[1]['failure_class']);
    }

    private function quote(int $id, ?int $customer = null): Quote
    {
        $quote = $this->getMockBuilder(Quote::class)
            ->disableOriginalConstructor()
            ->onlyMethods(['getId', 'getPayment'])
            ->getMock();
        $quote->method('getId')->willReturn($id);
        $quote->setData(['customer_id' => $customer, 'customer_email' => 'shopper@example.test', 'grand_total' => 0]);
        return $this->quotes[$id] = $quote;
    }

    private function order(int $quote, string $number): OrderInterface
    {
        $order = $this->createStub(OrderInterface::class);
        $order->method('getQuoteId')->willReturn($quote);
        $order->method('getIncrementId')->willReturn($number);
        return $order;
    }
}
