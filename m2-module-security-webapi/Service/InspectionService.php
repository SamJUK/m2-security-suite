<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityWebapi\Service;

use Psr\Log\LoggerInterface;
use SamJUK\SecurityWebapi\Model\Config;
use SamJUK\SecurityWebapi\Model\Inspector\InspectionRequest;
use SamJUK\SecurityWebapi\Model\Inspector\RequestInspector;
use SamJUK\SecurityWebapi\Model\Inspector\Rule;
use SamJUK\SecurityWebapi\Model\Inspector\RuleSet;

class InspectionService
{
    private ?RuleSet $ruleSet = null;

    public function __construct(
        private readonly Config $config,
        private readonly RequestInspector $inspector,
        private readonly EventLogger $events,
        private readonly LoggerInterface $logger
    ) {
    }

    /**
     * @return bool true when a rule in block mode matched
     */
    public function inspect(InspectionRequest $request, ?int $userType): bool
    {
        if (CallerContext::isTrusted($userType) && !$this->config->inspectTrustedCallers()) {
            return false;
        }

        $rules = $this->getRuleSet();
        if ($rules->isEmpty() || $rules->isPathAllowlisted($request->path)) {
            return false;
        }

        $block = false;
        foreach ($this->inspector->inspect($request, $rules) as $finding) {
            $this->events->high(
                'webapi.inspector.' . $finding->rule,
                sprintf(
                    'Request inspector rule %s matched on %s %s',
                    $finding->rule,
                    $request->method,
                    mb_substr($request->path, 0, 200)
                ),
                [
                    'rule' => $finding->rule,
                    'mode' => $finding->mode,
                    'method' => $request->method,
                    'path' => mb_substr($request->path, 0, 500),
                    'ip' => $this->events->clientIp(),
                    'user_type' => CallerContext::label($userType),
                    'anonymous_route' => $request->anonymous,
                    'snippet' => $finding->snippet,
                ]
            );
            $block = $block || $finding->mode === Config::MODE_BLOCK;
        }

        return $block;
    }

    public function getRuleSet(): RuleSet
    {
        if ($this->ruleSet === null) {
            $modes = [];
            foreach (Rule::ALL as $code) {
                $modes[$code] = $this->config->getRuleMode($code);
            }
            $this->ruleSet = new RuleSet(
                $modes,
                $this->config->getSuspiciousKeys(),
                $this->config->getMaxDepth(),
                $this->config->getMaxAnonymousBodyBytes(),
                $this->config->getPathAllowlist()
            );
            foreach ($this->ruleSet->getInvalidPathPatterns() as $pattern) {
                $this->logger->warning('[SecurityWebapi] ignoring invalid endpoint allowlist pattern: ' . $pattern);
            }
        }
        return $this->ruleSet;
    }
}
