<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Plugin\GraphQl;

use GraphQL\Language\AST\DocumentNode;
use Magento\Framework\GraphQl\Exception\ExceptionFormatter;
use Magento\Framework\GraphQl\Exception\GraphQlInputException;
use Magento\Framework\GraphQl\Query\QueryComplexityLimiter;
use Magento\Framework\GraphQl\Query\QueryParser;
use Magento\Framework\GraphQl\Query\QueryProcessor;
use Magento\Framework\GraphQl\Query\Resolver\ContextInterface;
use Magento\Framework\GraphQl\Schema;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityWebapi\Model\Config;

/**
 * Core applies depth, complexity, field-count, alias and introspection limits only when
 * exception detail is hidden, so developer mode (or display_errors) runs without them.
 */
class QueryProcessorPlugin
{
    public function __construct(
        private readonly Config $config,
        private readonly ExceptionFormatter $exceptionFormatter,
        private readonly QueryComplexityLimiter $queryComplexityLimiter,
        private readonly QueryParser $queryParser,
        private readonly LoggerInterface $logger
    ) {
    }

    public function beforeProcess(
        QueryProcessor $subject,
        Schema $schema,
        DocumentNode|string $source,
        ?ContextInterface $contextValue = null,
        ?array $variableValues = null,
        ?string $operationName = null
    ): ?array {
        try {
            if (!$this->config->enforceGraphQlLimitsWithDetail() || !$this->exceptionFormatter->shouldShowDetail()) {
                return null;
            }
            $document = is_string($source) ? $this->queryParser->parse($source) : $source;
            $this->queryComplexityLimiter->validateAliasCount($document);
            $this->queryComplexityLimiter->validateFieldCount($document);
            $this->queryComplexityLimiter->execute();
        } catch (GraphQlInputException $e) {
            throw $e;
        } catch (\Throwable $e) {
            $this->logger->warning('[SecurityWebapi] GraphQL limit guard failed open: ' . $e->getMessage());
        }
        return null;
    }
}
