<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service;

use Magento\Framework\App\ResourceConnection;
use Magento\Framework\FlagManager;
use Magento\Framework\Lock\LockManagerInterface;
use Psr\Log\LoggerInterface;
use SamJUK\SecurityBase\Api\DeploymentActionInterface;
use SamJUK\SecurityBase\Api\SecurityEventRepositoryInterface;
use SamJUK\SecurityBase\Model\Config;
use SamJUK\SecurityBase\Model\SecurityEventFactory;
use SamJUK\SecurityBase\Model\Severity;

class Deployment
{
    private const FLAG = 'samjuk_security_deploy';

    /** @param DeploymentActionInterface[] $actions */
    public function __construct(
        private readonly Config $config,
        private readonly LockManagerInterface $locks,
        private readonly FlagManager $flags,
        private readonly ResourceConnection $resource,
        private readonly SecurityEventFactory $factory,
        private readonly SecurityEventRepositoryInterface $events,
        private readonly AlertService $alerts,
        private readonly LoggerInterface $logger,
        private readonly array $actions = []
    ) {
    }

    public function record(string $revision, string $environment, string $refresh, string $actor): bool
    {
        if (!preg_match('#\A[a-zA-Z0-9][a-zA-Z0-9._/@:+-]{0,299}\z#', $revision)
            || !preg_match('/\A[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}\z/', $environment)
        ) {
            throw new \InvalidArgumentException('Supply a release revision and environment.');
        }
        if (!$this->config->isEnabled() || ($refresh !== '' && !isset($this->actions[$refresh]))) {
            throw new \RuntimeException('Security Suite or the requested deployment action is unavailable.');
        }
        if (!$this->locks->lock(self::FLAG, 0)) {
            throw new \RuntimeException('A deployment is already being recorded.');
        }
        try {
            $last = $this->flags->getFlagData(self::FLAG);
            if (($last['revision'] ?? null) === $revision && ($last['environment'] ?? null) === $environment) {
                return false;
            }
            $db = $this->resource->getConnection();
            $db->beginTransaction();
            try {
                $paths = $refresh === '' ? [] : $this->actions[$refresh]->apply();
                $data = compact('revision', 'environment', 'actor', 'refresh', 'paths');
                $data['deployed_at'] = gmdate('Y-m-d H:i:s');
                $event = $this->factory->create()
                    ->setEventType('suite.deployed')
                    ->setModule('base')
                    ->setSeverity(Severity::INFO)
                    ->setMessage(sprintf('Deployed %s to %s', $revision, $environment))
                    ->setEntityType('deployment')
                    ->setEntityId($environment)
                    ->setEventData($data);
                $this->events->save($event);
                if (!$event->getEventId() || !$this->flags->saveFlag(self::FLAG, $data)) {
                    throw new \RuntimeException('Could not save deployment history.');
                }
                $db->commit();
            } catch (\Throwable $e) {
                $db->rollBack();
                throw $e;
            }
            // The JSONL exporter writes immediately, outside the database transaction.
            try {
                $this->alerts->processEvent($event);
            } catch (\Throwable $e) {
                $this->logger->warning('[SecurityBase] Deployment recorded but reporting failed: ' . $e::class);
            }
            return true;
        } finally {
            $this->locks->unlock(self::FLAG);
        }
    }
}
