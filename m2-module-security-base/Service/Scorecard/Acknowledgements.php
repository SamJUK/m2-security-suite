<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityBase\Service\Scorecard;

use Magento\Framework\FlagManager;

/**
 * An acknowledgement covers one exact finding: when the check's status or message changes, it lapses.
 */
class Acknowledgements
{
    private const FLAG_CODE = 'samjuk_security_scorecard_ack';

    public function __construct(
        private readonly FlagManager $flagManager
    ) {
    }

    public function fingerprint(array $result): string
    {
        return hash('sha256', $result['status'] . '|' . $result['message']);
    }

    public function isAcknowledged(array $result): bool
    {
        return ($this->get($result['id'])['hash'] ?? null) === $this->fingerprint($result);
    }

    /**
     * @return array{hash: string, user: string, at: string}|null
     */
    public function get(string $checkId): ?array
    {
        return $this->all()[$checkId] ?? null;
    }

    public function expireChanged(array $results): void
    {
        $saved = $this->all();
        $current = $saved;
        foreach ($results as $result) {
            $id = $result['id'];
            if (isset($saved[$id]) && $result['status'] !== HardeningAuditor::STATUS_SKIPPED
                && $saved[$id]['hash'] !== $this->fingerprint($result)
            ) {
                unset($current[$id]);
            }
        }
        if ($current !== $saved) {
            $this->flagManager->saveFlag(self::FLAG_CODE, $current);
        }
    }

    public function acknowledge(array $result, string $user): void
    {
        $acknowledgements = $this->all();
        $acknowledgements[$result['id']] = [
            'hash' => $this->fingerprint($result),
            'user' => $user,
            'at' => gmdate('Y-m-d H:i:s'),
        ];
        $this->flagManager->saveFlag(self::FLAG_CODE, $acknowledgements);
    }

    private function all(): array
    {
        $data = $this->flagManager->getFlagData(self::FLAG_CODE);
        return is_array($data) ? $data : [];
    }
}
