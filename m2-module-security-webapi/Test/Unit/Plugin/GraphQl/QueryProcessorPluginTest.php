<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Test\Unit\Plugin\GraphQl;

use GraphQL\Language\AST\DocumentNode;
use Magento\Framework\GraphQl\Exception\ExceptionFormatter;
use Magento\Framework\GraphQl\Exception\GraphQlInputException;
use Magento\Framework\GraphQl\Query\QueryComplexityLimiter;
use Magento\Framework\GraphQl\Query\QueryParser;
use Magento\Framework\GraphQl\Query\QueryProcessor;
use Magento\Framework\GraphQl\Schema;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityWebapi\Model\Config;
use SamJUK\SecurityWebapi\Plugin\GraphQl\QueryProcessorPlugin;

class QueryProcessorPluginTest extends TestCase
{
    private QueryComplexityLimiter&MockObject $limiter;

    protected function setUp(): void
    {
        $this->limiter = $this->createMock(QueryComplexityLimiter::class);
    }

    public function testRegistersLimitsWhenDetailIsShown(): void
    {
        $document = new DocumentNode([]);
        $this->limiter->expects($this->once())->method('validateAliasCount')->with($document);
        $this->limiter->expects($this->once())->method('validateFieldCount')->with($document);
        $this->limiter->expects($this->once())->method('execute');

        $this->assertNull($this->call($this->plugin(true, true), $document));
    }

    public function testParsesStringSources(): void
    {
        $document = new DocumentNode([]);
        $parser = $this->createMock(QueryParser::class);
        $parser->expects($this->once())->method('parse')->with('{ cart { id } }')->willReturn($document);
        $this->limiter->expects($this->once())->method('validateAliasCount')->with($document);

        $this->call($this->plugin(true, true, $parser), '{ cart { id } }');
    }

    public function testLeavesCoreAloneWhenDetailIsHidden(): void
    {
        $this->limiter->expects($this->never())->method('execute');

        $this->call($this->plugin(true, false), new DocumentNode([]));
    }

    public function testDisabled(): void
    {
        $this->limiter->expects($this->never())->method('execute');

        $this->call($this->plugin(false, true), new DocumentNode([]));
    }

    public function testLimitViolationsReachTheClient(): void
    {
        $this->limiter->method('validateFieldCount')->willThrowException(new GraphQlInputException(__('too big')));

        $this->expectException(GraphQlInputException::class);
        $this->call($this->plugin(true, true), new DocumentNode([]));
    }

    public function testInternalErrorsFailOpen(): void
    {
        $this->limiter->method('execute')->willThrowException(new \RuntimeException('boom'));

        $this->assertNull($this->call($this->plugin(true, true), new DocumentNode([])));
    }

    private function call(QueryProcessorPlugin $plugin, DocumentNode|string $source): ?array
    {
        return $plugin->beforeProcess(
            $this->createMock(QueryProcessor::class),
            $this->createMock(Schema::class),
            $source
        );
    }

    private function plugin(bool $enabled, bool $showDetail, ?QueryParser $parser = null): QueryProcessorPlugin
    {
        $config = $this->createMock(Config::class);
        $config->method('enforceGraphQlLimitsWithDetail')->willReturn($enabled);
        $formatter = $this->createMock(ExceptionFormatter::class);
        $formatter->method('shouldShowDetail')->willReturn($showDetail);

        return new QueryProcessorPlugin(
            $config,
            $formatter,
            $this->limiter,
            $parser ?? $this->createMock(QueryParser::class),
            $this->createMock(LoggerInterface::class)
        );
    }
}
