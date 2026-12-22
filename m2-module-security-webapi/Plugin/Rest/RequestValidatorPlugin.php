<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Plugin\Rest;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Framework\Webapi\Exception as WebapiException;
use Magento\Framework\Webapi\Rest\Request as RestRequest;
use Magento\Webapi\Controller\Rest\RequestValidator;
use Magento\Webapi\Controller\Rest\Router;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityWebapi\Service\CallerContext;
use SamJUK\SecurityWebapi\Service\GuestCartOrderGuard;
use SamJUK\SecurityWebapi\Service\InspectionRequestFactory;
use SamJUK\SecurityWebapi\Service\InspectionService;
use SamJUK\SecurityWebapi\Service\IntegrationIpGuard;

/**
 * Runs after core has matched the route and authenticated the caller, and before
 * ServiceInputProcessor turns the body into objects (the CosmicSting/SessionReaper sink).
 */
class RequestValidatorPlugin
{
    public function __construct(
        private readonly RestRequest $request,
        private readonly Router $router,
        private readonly CallerContext $callerContext,
        private readonly InspectionRequestFactory $inspectionRequestFactory,
        private readonly InspectionService $inspectionService,
        private readonly GuestCartOrderGuard $guestCartOrderGuard,
        private readonly IntegrationIpGuard $integrationIpGuard,
        private readonly LoggerInterface $logger
    ) {
    }

    public function afterValidate(RequestValidator $subject, mixed $result): mixed
    {
        try {
            $route = $this->router->match($this->request);
            $method = (string) $this->request->getMethod();
            $path = (string) $this->request->getPathInfo();
            $userType = $this->callerContext->userType();

            $forbidden = $userType === UserContextInterface::USER_TYPE_INTEGRATION
                && $this->integrationIpGuard->check((int) $this->callerContext->userId(), 'rest');
            $hideRoute = !$forbidden && $this->guestCartOrderGuard->check($route, $method, $path);
            $block = !$forbidden && !$hideRoute && $this->inspectionService->inspect(
                $this->inspectionRequestFactory->create(
                    $this->request,
                    in_array('anonymous', (array) $route->getAclResources(), true)
                ),
                $userType
            );
        } catch (\Throwable $e) {
            $this->logger->warning('[SecurityWebapi] REST guard failed open: ' . $e->getMessage());
            return $result;
        }

        if ($forbidden) {
            throw new WebapiException(__('Forbidden'), 0, WebapiException::HTTP_FORBIDDEN);
        }
        if ($hideRoute) {
            throw new WebapiException(__('Request does not match any route.'), 0, WebapiException::HTTP_NOT_FOUND);
        }
        if ($block) {
            throw new WebapiException(__('Bad request'), 0, WebapiException::HTTP_BAD_REQUEST);
        }

        return $result;
    }
}
