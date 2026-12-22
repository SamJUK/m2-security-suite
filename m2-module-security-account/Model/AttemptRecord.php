<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Model;

class AttemptRecord
{
    public function __construct(
        public readonly string $kind,
        public readonly string $action,
        public readonly string $outcome,
        public readonly string $usernameHash,
        public readonly ?string $username,
        public readonly ?string $emailDomain,
        public readonly ?int $userId,
        public readonly string $ip,
        public readonly string $ipPrefix,
        public readonly ?string $userAgentHash,
        public readonly string $channel,
        public readonly int $createdAt,
        public readonly bool $ipAttributable = true
    ) {
    }

    public function toRow(): array
    {
        return [
            'kind' => $this->kind,
            'action' => $this->action,
            'outcome' => $this->outcome,
            'username_hash' => $this->usernameHash,
            'username' => $this->username,
            'email_domain' => $this->emailDomain,
            'user_id' => $this->userId,
            'ip' => $this->ip,
            'ip_prefix' => $this->ipPrefix,
            'user_agent_hash' => $this->userAgentHash,
            'channel' => $this->channel,
            'created_at' => gmdate('Y-m-d H:i:s', $this->createdAt),
        ];
    }
}
