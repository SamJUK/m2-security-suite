<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAudit\Service;

use Magento\Authorization\Model\UserContextInterface;
use Magento\Backend\Model\Auth\Session as AuthSession;
use Magento\Framework\App\Area;
use Magento\Framework\App\ResourceConnection;
use Magento\Framework\App\State;
use SamJUK\SecurityBase\Service\ClientIp;

/**
 * Who is making a change through Magento: admin session, API caller or CLI user.
 */
class ActorResolver
{
    public const VIA_ADMIN = 'admin';
    public const VIA_API = 'api';
    public const VIA_CLI = 'cli';
    public const VIA_UNKNOWN = 'unknown';

    private const API_AREAS = [Area::AREA_WEBAPI_REST, Area::AREA_WEBAPI_SOAP, Area::AREA_GRAPHQL];

    public function __construct(
        private readonly State $appState,
        private readonly AuthSession $authSession,
        private readonly UserContextInterface $userContext,
        private readonly ClientIp $clientIp,
        private readonly ResourceConnection $resource
    ) {
    }

    /**
     * @return array{admin_id: ?int, username: ?string, ip: ?string, via: string}
     */
    public function resolve(): array
    {
        if (PHP_SAPI === 'cli') {
            return $this->actor(null, 'cli:' . self::cliUser(), null, self::VIA_CLI);
        }

        $ip = $this->clientIp->get();
        $ip = $ip === ClientIp::UNKNOWN ? null : $ip;

        try {
            $area = $this->appState->getAreaCode();
        } catch (\Throwable) {
            $area = null;
        }

        try {
            if ($area === Area::AREA_ADMINHTML && ($user = $this->authSession->getUser())) {
                return $this->actor((int) $user->getId(), (string) $user->getUserName(), $ip, self::VIA_ADMIN);
            }
            if (in_array($area, self::API_AREAS, true)) {
                $id = (int) $this->userContext->getUserId();
                return match ((int) $this->userContext->getUserType()) {
                    UserContextInterface::USER_TYPE_ADMIN => $this->actor($id, $this->adminUsername($id), $ip, self::VIA_API),
                    UserContextInterface::USER_TYPE_INTEGRATION => $this->actor(null, 'integration:' . $id, $ip, self::VIA_API),
                    default => $this->actor(null, null, $ip, self::VIA_API),
                };
            }
        } catch (\Throwable) {
            // Fall through: an unresolvable actor is recorded as unknown, never fatal.
        }

        return $this->actor(null, null, $ip, self::VIA_UNKNOWN);
    }

    public static function cliUser(): string
    {
        $user = function_exists('posix_geteuid') ? (posix_getpwuid(posix_geteuid())['name'] ?? null) : null;
        return $user ?: (get_current_user() ?: 'unknown');
    }

    private function adminUsername(int $userId): ?string
    {
        $connection = $this->resource->getConnection();
        $username = $connection->fetchOne(
            $connection->select()
                ->from($this->resource->getTableName('admin_user'), ['username'])
                ->where('user_id = ?', $userId)
        );
        return $username !== false ? (string) $username : null;
    }

    private function actor(?int $adminId, ?string $username, ?string $ip, string $via): array
    {
        return ['admin_id' => $adminId, 'username' => $username, 'ip' => $ip, 'via' => $via];
    }
}
