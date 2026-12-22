<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityCsp\Controller\Report;

use Magento\Framework\App\Action\HttpPostActionInterface;
use Magento\Framework\App\CsrfAwareActionInterface;
use Magento\Framework\App\Request\Http as HttpRequest;
use Magento\Framework\App\Request\InvalidRequestException;
use Magento\Framework\App\RequestInterface;
use Magento\Framework\Controller\Result\Raw;
use Magento\Framework\Controller\Result\RawFactory;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Service\ClientIp;
use SamJUK\SecurityBase\Service\SecurityEventService;
use SamJUK\SecurityCsp\Model\Config;
use SamJUK\SecurityCsp\Service\ReportParser;
use SamJUK\SecurityCsp\Service\Throttle;
use SamJUK\SecurityCsp\Service\ViolationIngestService;

/**
 * Anonymous and CSRF-exempt: browsers post here without cookies or form keys. Rejects anything
 * that is not a CSP report, and answers 204 once past that, over the rate limit included.
 */
class Index implements HttpPostActionInterface, CsrfAwareActionInterface
{
    public const EVENT_THROTTLED = 'csp.report.throttled';

    private const THROTTLE_EVENT_SECONDS = 600;

    public function __construct(
        private readonly HttpRequest $request,
        private readonly RawFactory $rawFactory,
        private readonly Config $config,
        private readonly ReportParser $parser,
        private readonly ViolationIngestService $ingest,
        private readonly Throttle $throttle,
        private readonly ClientIp $clientIp,
        private readonly SecurityEventService $events,
        private readonly LoggerInterface $logger
    ) {
    }

    public function execute(): Raw
    {
        if (!$this->config->isIngestEnabled()) {
            return $this->respond(404);
        }

        $ip = $this->clientIp->get();
        $limit = $this->config->getRatePerMinute();
        if (!$this->throttle->allowPerMinute('ip:' . $ip, $limit)) {
            if ($this->throttle->claim('throttled:' . $ip, self::THROTTLE_EVENT_SECONDS)) {
                $this->events->low(
                    self::EVENT_THROTTLED,
                    Config::MODULE,
                    sprintf('CSP report endpoint throttled %s after %d requests in a minute', $ip, $limit),
                    'ip',
                    $ip,
                    ['limit_per_minute' => $limit]
                );
            }
            return $this->respond(204);
        }

        if ((int) $this->request->getServer('CONTENT_LENGTH') > ReportParser::MAX_BODY_BYTES) {
            return $this->respond(413);
        }

        try {
            $reports = $this->parser->parse(
                (string) $this->request->getHeader('Content-Type'),
                (string) $this->request->getContent()
            );
            $this->ingest->ingest($reports);
        } catch (\DomainException $e) {
            return $this->respond((int) $e->getCode());
        } catch (\Throwable $e) {
            $this->logger->warning('[SecurityCsp] CSP report ingest failed: ' . $e->getMessage());
        }

        return $this->respond(204);
    }

    public function createCsrfValidationException(RequestInterface $request): ?InvalidRequestException
    {
        return null;
    }

    public function validateForCsrf(RequestInterface $request): ?bool
    {
        return true;
    }

    private function respond(int $code): Raw
    {
        $result = $this->rawFactory->create();
        $result->setHttpResponseCode($code);
        $result->setHeader('Cache-Control', 'no-store', true);
        $result->setContents('');
        return $result;
    }
}
