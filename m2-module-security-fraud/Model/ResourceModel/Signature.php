<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityFraud\Model\ResourceModel;

use Magento\Framework\Model\ResourceModel\Db\AbstractDb;

class Signature extends AbstractDb
{
    public const TABLE = 'samjuk_security_fraud_signature';

    protected function _construct()
    {
        $this->_init(self::TABLE, 'signature_id');
    }

    /**
     * The same value flagged again is refreshed and reactivated rather than duplicated.
     */
    public function upsert(string $type, string $valueHmac, ?string $note, int $expiresAt, ?string $createdBy): void
    {
        $this->getConnection()->insertOnDuplicate(
            $this->getMainTable(),
            [
                'type' => $type,
                'value_hmac' => $valueHmac,
                'note' => $note === null ? null : mb_substr($note, 0, 255),
                'expires_at' => gmdate('Y-m-d H:i:s', $expiresAt),
                'is_active' => 1,
                'created_by' => $createdBy === null ? null : mb_substr($createdBy, 0, 40),
            ],
            ['note', 'expires_at', 'is_active', 'created_by']
        );
    }

    /**
     * @param string[] $hmacs
     * @return array<int, array{signature_id: string, type: string, value_hmac: string, note: ?string}>
     */
    public function activeMatches(array $hmacs, int $now): array
    {
        if ($hmacs === []) {
            return [];
        }
        $connection = $this->getConnection();
        return $connection->fetchAll(
            $connection->select()
                ->from($this->getMainTable(), ['signature_id', 'type', 'value_hmac', 'note'])
                ->where('value_hmac IN (?)', array_values(array_unique($hmacs)))
                ->where('is_active = 1')
                ->where('expires_at IS NULL OR expires_at > ?', gmdate('Y-m-d H:i:s', $now))
        );
    }

    public function deleteById(int $signatureId): int
    {
        return $this->getConnection()->delete($this->getMainTable(), ['signature_id = ?' => $signatureId]);
    }
}
