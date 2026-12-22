# Accounts and logins

`SamJUK_SecurityAccount` records logins, password resets and registrations.
[Configure account controls](USAGE.md) under **Stores > Configuration > Security Suite > Accounts and Logins** (`samjuk_security_account/*`).

Detectors start in `log` mode, the Admin IP allowlist is empty and breached password checks are off.
If a guarded check fails, the module logs the fault once per request and lets Magento continue.

[Upgrading](../UPGRADING.md) removes the old Login and Customer Account tables and settings.

## Where attempts are captured

`samjuk_security_account_attempt` stores one row per attempt.

| Channel (`channel`) | Entry point | Hook |
|---|---|---|
| `web` customer | `customer/account/loginPost`, checkout `customer/ajax/login` | `Customer\Model\AccountManagement::authenticate` (around) |
| `token_customer` | REST `POST /V1/integration/customer/token` and the corresponding SOAP service | same, flagged by a plugin on `Integration\Model\CustomerTokenService` |
| `graphql` | `generateCustomerToken` | same, through `CustomerTokenService` |
| `web` admin | admin login form | `Backend\Model\Auth::login` (success), `backend_auth_user_login_failed` (failure) |
| `token_admin` | `POST /V1/integration/admin/token`; with 2FA also `/V1/tfa/provider/*/authenticate` | `Integration\Model\AdminTokenService::createAdminAccessToken` (around) |

- **Outcome** is `success`, `failure` or `locked`. Locks include account lockouts and token throttling (`oauth/authentication_lock`), even before authentication.
- **Admin** failures use the original exception. On two-factor routes a successful password check alone does not confirm 2FA.
- **Login as Customer** bypasses the hook via `Session::loginById`.
- **Resets and registrations** use the same table with `action` set to `reset` or `register`.

### What is stored

| Column | Admin | Customer |
|---|---|---|
| `username_hash` | HMAC-SHA256 of the lowercased username | HMAC-SHA256 of the normalised email |
| `username` | yes | never |
| `email_domain` | no | yes |
| `user_id` | on success | on success |
| `ip`, `ip_prefix` (/24 or /48), `user_agent_hash`, `channel`, `created_at` | yes | yes |

Hashes use the installation secret and include the account kind.
Email normalisation lowercases the address and removes `+tags`.
Gmail also ignores dots and treats `googlemail.com` as `gmail.com`, so `J.ane+shop@gmail.com` and `jane@gmail.com` count as one identity.
Treat hashes, IPs and user IDs as [sensitive data](../docs/data-handling.md).

Daily cron `samjuk_security_account_daily` refreshes the failure baseline and deletes attempts older than `general/retention_days`.
The default and minimum are 30 days to support the Admin network check.

## Detectors

Login rules count `locked` attempts as failures and suppress repeat alerts per IP or account until the throttle expires.
The first successful Admin login establishes history.
Later logins use prior successes for comparison.

Blank thresholds and windows vary by up to 20% per install.
Run `bin/magento security:config:effective` to see actual values.

| Event | Severity | Fires when (default) | Modes |
|---|---|---|---|
| `account.bruteforce.ip` | HIGH | 10 admin or 20 customer failures from one IP in 5 min | off, log, block |
| `account.bruteforce.user` | HIGH | 10 failures for one account in 15 min, from any IPs | off, log |
| `account.stuffing.ip` | HIGH | one IP fails for 10 different accounts in 5 min | off, log, block |
| `account.stuffing.global` | CRITICAL | failures in 5 min exceed max(50, 5 x the 7-day average per 5 min); at most hourly | off, log |
| `account.takeover.suspect` | HIGH | a success after 5 failed logins from that IP for other accounts in 15 min, including repeat failures | off, log |
| `account.admin.new_ip` | MEDIUM | admin success from a /24 (IPv6 /48) not in that admin's successes of the last 30 days | off, log |
| `account.admin.new_country` | MEDIUM | as above by country, only with a local GeoIP database (see [the setup guide](USAGE.md)) | off, log |
| `account.locked.attempt` | LOW | an attempt core refused as locked or throttled; once per account per 10 min | off, log |

Until the daily baseline runs, the global spike check uses the configured floor.

In `block` mode, IP rules add entries to the [Base blocklist](../m2-module-security-base/README.md#blocklist-and-enforcement) for `general/block_ttl` seconds (default 3600).
Base exempts allowlisted, Admin, trusted proxy and private addresses.
Its enforcement settings determine which requests are refused.

Per-IP rules skip unresolved addresses and trusted proxies.
[Configure forwarded headers](../m2-module-security-base/USAGE.md#verify-the-client-ip) to keep shoppers behind a proxy or CDN separate.

## Password reset and registration velocity

| Event | Counted at | Default limit |
|---|---|---|
| `account.reset.flood` (MEDIUM) | storefront forgot-password, REST `PUT /V1/customers/password`, GraphQL `requestPasswordResetEmail` | 5 per IP or 5 per account in 15 min |
| `account.register.flood` (MEDIUM) | storefront sign-up, REST `POST /V1/customers`, GraphQL `createCustomer` / `createCustomerV2` | 5 per IP or 30 per email domain in an hour |

| Reset request | Hook |
|---|---|
| Accepted storefront or REST request | `AccountManagement::initiatePasswordReset` after `Magento_Security` |
| Refused by Magento (recorded as `locked`) | `Security\Model\SecurityManager::performSecurityCheck` |
| GraphQL, including unknown email addresses | Resolver, since Magento skips its usual throttle here and unknown addresses never reach `initiatePasswordReset` |

Registrations count once at the outermost `createAccount` or `createAccountWithPasswordHash` call.
Admin-created customers, imports, CLI and Admin-initiated resets are excluded.

The detector alerts at the threshold and, in `block` mode, refuses requests above it.
Magento’s own locks, throttling, reset limits, 2FA and reCAPTCHA still apply.

## Admin IP allowlist

The Admin form and token route check `admin_allowlist/ips` before the password.
An empty list or `off` disables the check.
Existing sessions are unaffected.

An unlisted IP raises HIGH `account.admin.ip_denied` at most once per ten minutes.
`log` allows the attempt and `block` returns Magento’s usual authentication failure.

Explicit Base Admin IPs and allowlist entries also qualify unless Base classifies the address as reserved or a trusted proxy first.
Add private networks and trusted proxies directly to the Admin IP allowlist if needed.

## Breached password check

The check starts disabled (`breached_password/mode`).
It sends the first five hexadecimal characters of the SHA-1 digest to Troy Hunt’s [Pwned Passwords range API](https://haveibeenpwned.com/API/v3#PwnedPasswords) with `Add-Padding: true`.
The client times out after two seconds and caches each response by prefix for one day.
Suite events exclude the password, its digest and the prefix.
A failed lookup leaves the request unchanged.

| Where | Log | Block |
|---|---|---|
| successful admin or customer login (once per account per day) | MEDIUM `account.password.breached` | same, logins are never refused |
| customer registration (`createAccount`), password change (`changePassword`, `changePasswordById`), reset (`resetPassword`) | MEDIUM event | refused: "This password has appeared in a data breach, choose another." |

Only these points see the plaintext password, and only as a method argument. Admin password
changes are not checked.

See [Contributing](../CONTRIBUTING.md) for test instructions.
