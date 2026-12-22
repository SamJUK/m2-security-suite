<?php

// Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
// SPDX-License-Identifier: OSL-3.0

declare(strict_types=1);

namespace SamJUK\SecurityAccount\Service;

use Magento\Framework\Exception\AuthenticationException;
use SamJUK\SecurityAccount\Model\Config;
use SamJUK\SecurityBase\Model\IpAddress;
use SamJUK\SecurityBase\Model\Severity;
use SamJUK\SecurityBase\Service\Allowlist;
use SamJUK\SecurityBase\Service\ClientIp;

/**
 * Checked before the password, so a refused login looks exactly like a wrong password
 * (same exception, same message as Backend\Model\Auth and AdminTokenService) and never
 * confirms a credential. The IPs listed here and base's admin IPs and allowlist entries pass;
 * private, reserved and proxy addresses get no exemption.
 */
class AdminIpAllowlist
{
    public const ALLOW = 'allow';
    public const LOG = 'log';
    public const DENY = 'deny';

    public const CORE_MESSAGE = 'The account sign-in was incorrect or your account is disabled temporarily. '
        . 'Please wait and try again later.';

    private const ALERT_TTL = 600;

    public function __construct(
        private readonly Config $config,
        private readonly ClientIp $clientIp,
        private readonly Allowlist $baseAllowlist,
        private readonly AlertThrottle $throttle,
        private readonly EventLogger $events,
        private readonly Guard $guard
    ) {
    }

    /**
     * Fails open: a fault while deciding lets the login continue to core.
     *
     * @throws AuthenticationException when the mode is block and the client IP is not allowed
     */
    public function enforce(string $channel): void
    {
        $decision = $this->guard->run(fn (): string => $this->evaluate($channel), 'checking the admin IP allowlist', self::ALLOW);
        if ($decision === self::DENY) {
            throw new AuthenticationException(__(self::CORE_MESSAGE));
        }
    }

    private function evaluate(string $channel): string
    {
        $mode = $this->config->getAdminAllowlistMode();
        $list = $this->config->getAdminAllowlist();
        if ($mode === Config::MODE_OFF || $list === []) {
            return self::ALLOW;
        }

        $ip = $this->clientIp->get();
        $decision = self::decide($mode, $ip, $list, $this->isBaseAllowed($ip));
        if ($decision !== self::ALLOW) {
            $this->alert($ip, $channel, $decision);
        }
        return $decision;
    }

    public function wouldDeny(string $mode, string $ip, array $list): bool
    {
        return self::decide($mode, $ip, $list, $this->isBaseAllowed($ip)) === self::DENY;
    }

    /**
     * @param string[] $list canonical IPs and CIDRs
     */
    public static function decide(string $mode, ?string $ip, array $list, bool $baseAllowed): string
    {
        if ($mode === Config::MODE_OFF || $list === []) {
            return self::ALLOW;
        }
        if ($ip !== null && ($baseAllowed || IpAddress::inAnyCidr($ip, $list))) {
            return self::ALLOW;
        }
        return $mode === Config::MODE_BLOCK ? self::DENY : self::LOG;
    }

    private function isBaseAllowed(string $ip): bool
    {
        return in_array(
            $this->baseAllowlist->staticMatch($ip),
            [Allowlist::REASON_ADMIN_IP, Allowlist::REASON_ALLOWLIST],
            true
        );
    }

    private function alert(string $ip, string $channel, string $decision): void
    {
        $key = 'admin_ip_denied.' . $ip;
        if ($this->throttle->isClaimed($key)) {
            return;
        }
        $this->throttle->claim($key, self::ALERT_TTL);

        $this->events->log(
            Severity::HIGH,
            'account.admin.ip_denied',
            sprintf(
                'Admin login attempt from %s, outside the admin IP allowlist, via %s: %s',
                $ip,
                $channel,
                $decision === self::DENY ? 'refused before the password was checked' : 'allowed (log mode)'
            ),
            'ip',
            $ip,
            ['ip' => $ip, 'channel' => $channel, 'mode' => $decision === self::DENY ? Config::MODE_BLOCK : Config::MODE_LOG]
        );
    }
}
