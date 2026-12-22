<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Plugin\GraphQl;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\App\Response\Http as HttpResponse;
use Magento\Framework\App\ResponseInterface;
use Magento\Framework\Controller\Result\JsonFactory;
use Magento\Framework\HTTP\PhpEnvironment\Request as HttpRequest;
use Magento\GraphQl\Controller\GraphQl;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityWebapi\Service\CallerContext;
use SamJUK\SecurityWebapi\Service\InspectionRequestFactory;
use SamJUK\SecurityWebapi\Service\InspectionService;
use SamJUK\SecurityWebapi\Service\IntegrationIpGuard;

class ControllerPlugin
{
    public function __construct(
        private readonly CallerContext $callerContext,
        private readonly InspectionRequestFactory $inspectionRequestFactory,
        private readonly InspectionService $inspectionService,
        private readonly IntegrationIpGuard $integrationIpGuard,
        private readonly JsonFactory $jsonFactory,
        private readonly HttpResponse $httpResponse,
        private readonly LoggerInterface $logger
    ) {
    }

    public function aroundDispatch(GraphQl $subject, callable $proceed, RequestInterface $request): ResponseInterface
    {
        try {
            $denied = $this->evaluate($request);
        } catch (\Throwable $e) {
            $this->logger->warning('[SecurityWebapi] GraphQL guard failed open: ' . $e->getMessage());
            $denied = null;
        }

        return $denied ?? $proceed($request);
    }

    private function evaluate(RequestInterface $request): ?ResponseInterface
    {
        if (!$request instanceof HttpRequest) {
            return null;
        }

        $userType = $request->getHeader('Authorization')
            ? $this->callerContext->userType()
            : UserContextInterface::USER_TYPE_GUEST;
        if ($userType === UserContextInterface::USER_TYPE_INTEGRATION
            && $this->integrationIpGuard->check((int) $this->callerContext->userId(), 'graphql')
        ) {
            return $this->deny(403, 'Forbidden');
        }

        $anonymous = $userType === null || $userType === UserContextInterface::USER_TYPE_GUEST;

        if ($this->inspectionService->inspect($this->inspectionRequestFactory->create($request, $anonymous), $userType)) {
            return $this->deny(400, 'Bad request');
        }

        return null;
    }

    private function deny(int $status, string $message): ResponseInterface
    {
        $result = $this->jsonFactory->create();
        $result->setHttpResponseCode($status);
        $result->setData(['errors' => [['message' => $message]]]);
        $result->renderResult($this->httpResponse);
        return $this->httpResponse;
    }
}
