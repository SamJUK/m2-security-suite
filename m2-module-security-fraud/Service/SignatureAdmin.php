<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Service;

use Magento\Backend\Model\Auth\Session as AuthSession;
use Magento\Framework\Exception\LocalizedException;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityFraud\Model\ResourceModel\Signature;

/**
 * Adding and removing signatures from the admin, each logged with the acting admin.
 */
class SignatureAdmin
{
    public const MAX_DAYS = 365;

    public function __construct(
        private readonly Signature $signatures,
        private readonly SignatureValues $values,
        private readonly AuthSession $authSession,
        private readonly EventLogger $events
    ) {
    }

    /**
     * @param array<int, array{type: string, canonical: string}> $pairs
     * @throws LocalizedException
     */
    public function add(array $pairs, int $days, ?string $note, bool $domainConfirmed, ?string $orderIncrementId = null): int
    {
        if ($pairs === []) {
            throw new LocalizedException(__('Choose at least one value to flag.'));
        }
        if ($days < 1 || $days > self::MAX_DAYS) {
            throw new LocalizedException(__('Set an expiry between 1 and %1 days.', self::MAX_DAYS));
        }
        $types = array_column($pairs, 'type');
        if (in_array(SignatureValues::EMAIL_DOMAIN, $types, true) && !$domainConfirmed) {
            throw new LocalizedException(__('An email domain signature applies to every customer at that domain. Tick the confirmation to add it.'));
        }

        $expiresAt = time() + $days * 86400;
        $admin = $this->adminName();
        foreach ($pairs as $pair) {
            $this->signatures->upsert($pair['type'], $this->values->hmac($pair['type'], $pair['canonical']), $note, $expiresAt, $admin);
        }

        $this->events->log(
            Severity::INFO,
            'fraud.signature.added',
            sprintf('%s added %d fraud signature(s) (%s) for %d days%s', $admin ?? 'unknown', count($pairs), implode(', ', $types), $days, $orderIncrementId ? ' from order ' . $orderIncrementId : ''),
            $orderIncrementId ? 'order' : null,
            $orderIncrementId,
            ['types' => $types, 'days' => $days, 'admin' => $admin, 'order' => $orderIncrementId]
        );
        return count($pairs);
    }

    public function delete(int $signatureId): bool
    {
        $deleted = $this->signatures->deleteById($signatureId) > 0;
        if ($deleted) {
            $admin = $this->adminName();
            $this->events->log(
                Severity::INFO,
                'fraud.signature.removed',
                sprintf('%s removed fraud signature %d', $admin ?? 'unknown', $signatureId),
                'signature',
                (string) $signatureId,
                ['admin' => $admin]
            );
        }
        return $deleted;
    }

    private function adminName(): ?string
    {
        $user = $this->authSession->getUser();
        return $user ? (string) $user->getUserName() : null;
    }
}
