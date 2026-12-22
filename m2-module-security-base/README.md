# Security Base

[Configure Security Base](USAGE.md) under **Stores > Configuration > Security Suite > Security Base** (`samjuk_security/*`).
`SamJUK_SecurityBase` logs events for all eight modules.
It monitors the blocklist by default and starts with all alert channels off.

## Operational health

| Permission | Access |
|---|---|
| **View Setup and Operational Health** | **Security > Getting Started** |
| Also grant **View Security Events** | The same checks on **Security > Dashboard** |
| **Send Test Alerts** | Send a [direct test](USAGE.md#test-delivery) to an enabled email, Slack, Discord or webhook destination |
| **Download Diagnostics** | Save a JSON summary locally |

Configuration, drift reviews and the hardening scorecard have separate permissions.

Expand **Module settings, scheduled scans and alert delivery** for default settings and UTC timestamps.

- **Modes.** Each enabled module counts once. Any block, quarantine or hold takes precedence over monitoring. Base shows blocklist mode. Check individual rules, areas and exceptions in Configuration.
- **Cron.** “Current” requires a heartbeat within two hours and a successful dispatch within 30 minutes.
- **Scans.** History starts with the first scheduled run after upgrade. A completed scan may have findings. Incomplete or failed runs keep the previous success time.
- **Drift.** Totals cover Audit and Integrity. A baseline means stored rows exist. Compare them with a trusted deployment.
- **Alerts.** Failed counts include all retained queue failures, including messages delayed by cron outages. Direct tests bypass the queue.

Diagnostics contain versions, modes, flags, counts and timestamps.
Development branches and unrecognised versions appear as unknown.
Event messages, destination addresses and raw configuration are excluded.
Review the file before sharing it.

## Client IP resolution

By default the client address is `REMOTE_ADDR`.
Only a proxy listed in `samjuk_security/network/trusted_proxies` (empty by default) can supply a header selected by `samjuk_security/network/forwarded_header`.

| Header | Address used |
|---|---|
| `none` (default) | Socket address |
| `X-Forwarded-For` | First untrusted hop from the right. A malformed hop stops the walk at the nearest trusted proxy. |
| `CF-Connecting-IP`, `True-Client-IP`, `X-Real-IP` | A single valid IP |

`SamJUK\SecurityBase\Service\ClientIp::get()` and `SamJUK\SecurityBase\Helper\IpHelper::getClientIp()` return canonical lowercase addresses.
IPv4-mapped IPv6 becomes IPv4.
Unresolvable addresses return `0.0.0.0`.

## Allowlist

`BlocklistService::blockIp()` refuses to list statically allowlisted addresses and logs INFO `blocklist.refused.allowlisted`.

The blocklist exempts these addresses.

- loopback, RFC1918, link-local, CGNAT (`100.64.0.0/10`), `0.0.0.0/8`, IPv6 `::1`, ULA
  (`fc00::/7`) and link-local (`fe80::/10`)
- trusted proxies
- `samjuk_security/allowlist/admin_ips` (textarea, IPs or CIDRs)
- rows in `samjuk_security_allowlist` (**Security > Allowlist**, or the CLI below)
- Googlebot, Bingbot and Applebot, when `samjuk_security/allowlist/verify_search_engines` is on
  (default) and reverse DNS plus forward confirmation agree. The user agent alone proves
  nothing. Lookups only happen for a blocklisted address that claims to be a crawler, and the
  answer is cached for 24 hours.

## Blocklist and enforcement

Use canonical IP addresses or CIDRs.
By default `blockIp()` also lists the IPv6 /64, which may affect other users.
Set `samjuk_security/blocklist/ipv6_block_prefix` to `0` to disable prefix blocking.

The suite caches IP lookups for five minutes and keeps a shared CIDR list.
Resource model writes invalidate cached results after commit, so an unblock takes effect on the next request.

A plugin on `FrontControllerInterface::dispatch` checks these settings.

| Setting | Path | Default |
|---|---|---|
| Mode | `samjuk_security/blocklist/enforce_mode` | `log` |
| Storefront | `samjuk_security/blocklist/enforce_frontend` | `1` |
| Admin | `samjuk_security/blocklist/enforce_adminhtml` | `0` |
| REST | `samjuk_security/blocklist/enforce_webapi_rest` | `0` |
| SOAP | `samjuk_security/blocklist/enforce_webapi_soap` | `0` |
| GraphQL | `samjuk_security/blocklist/enforce_graphql` | `0` |

| Mode | Result |
|---|---|
| `off` | Skip lookup |
| `log` | Allow the request and log LOW `blocklist.match` once per IP per throttle window (nominally ten minutes) |
| `block` | Return HTTP 403 and log the same throttled event |

The allowlist takes priority.
Lookup errors allow the request and go to `system.log`.
The legacy `samjuk_security/blocklist/enforce_ip=1` migrates to storefront blocking only.

### Where enforcement does not apply

Varnish, CDN and Magento full-page cache hits can bypass enforcement.
Block at the edge to cover cached pages.
The plugin also excludes `pub/static`, `pub/media`, `health_check.php`, cron and CLI.

## Event log

Modules write to `samjuk_security_events` through `SecurityEventService`.

```php
$this->securityEventService->high('account.bruteforce.ip', 'account', $message, 'ip', $ip, $data);
```

### Event fields

| Field | Accepted values |
|---|---|
| `module` | Lowercase short name. The writer strips legacy prefixes, so `SamJUK_SecurityCustomerAccount` becomes `customeraccount`. |
| `event_type` | Lowercase dotted name such as `blocklist.match` or `suite.config.changed` |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `INFO`. Other values throw an exception. |

The upgrade normalises legacy module names but preserves upper-case event types.

### Hash chain

Each row stores `prev_hash` and
`event_hash = sha256(prev_hash . "|" . canonical JSON of {event_type, severity, module,
entity_type, entity_id, ip_address, message, event_data, created_at})`. Writers queue on a single
chain-head row (`samjuk_security_event_chain`) locked `FOR UPDATE`, which also records the newest
event, so deleting rows from the end is detectable too.

[Event verification](USAGE.md#check-the-event-history) reports the first break (an edited row, a re-hashed row, a missing hash, or a chain head
ahead of the table) and exits 1. A missing ID can be a retention gap.
Retention deletes by severity and records runs that delete events as INFO `events.retention.pruned`.

The chain alone cannot establish the integrity of a compromised database.
Forward events to an independent host through JSON Lines export or a webhook and compare the records.

## Alerting

Email, Slack and Discord start at HIGH severity and the JSON webhook starts at MEDIUM.
Slack and Discord share one destination and threshold.
[Configure Discord](USAGE.md#test-delivery) to show the project, environment, severity, a short message, module and UTC time.
Existing Discord URLs ending in `/slack` use the compact format on the next delivery, including queued alerts.
Magento masks both URLs in Admin and encrypts them in the database.
Run `bin/magento setup:upgrade` to encrypt existing URLs.
Keep the matching Magento encryption key. If you roll back to v0.0.3, restore the original webhook settings before restarting alert delivery.
Keep old backups and configuration exports private, as they may contain the original URLs.
The JSON webhook includes a signature when a secret is set.

`AlertService::processEvent()` queues eligible events.
The cron job `samjuk_security_alert_dispatch` runs every minute and processes up to 100 queued alerts per run.

- HTTP delivery has a three-second connection timeout and a five-second total timeout.
  It accepts HTTP and HTTPS, follows no redirects and treats any non-2xx response as a failure.
- The dispatcher retries after 1, 5 and 15 minutes before marking an alert `failed`.
- It cancels a queued alert if the channel is disabled when it claims the alert.
- A failed alert raises HIGH `alert.channel.failed` for that channel at most once an hour.

With `samjuk_security/alerting/critical_sync` on (the default), the dispatcher attempts CRITICAL Slack, Discord and webhook deliveries immediately.
Email always waits for cron.

### Per-channel limits

- Identical event type, severity, IP and entity count once per five minutes.
- The default cap is 50 queued non-CRITICAL alerts (`cap_per_window`) per 300 seconds (`cap_window`). Events below threshold consume no quota. CRITICAL alerts bypass the cap.
- At the end of a capped window, one digest lists suppressed counts and event types.

Slack escapes `&`, `<` and `>` in messages, including submitted usernames.

[Test delivery and verify webhook signatures](USAGE.md#test-delivery).

### JSON Lines export

`samjuk_security/alerting/jsonl_enabled` (default off) appends every event, whatever its
severity and with no cap, to `var/log/security-events.jsonl` (`jsonl_file` sets another name
inside `var/log`). One object per line:

```json
{"ts":"2026-09-29T19:10:06+00:00","event_id":412,"event_type":"blocklist.match","severity":"LOW","module":"base","message":"Blocklisted IP 203.0.113.50 blocked in frontend","entity_type":"ip","entity_id":"203.0.113.50","ip_address":"203.0.113.50","user_agent":"curl/8.5.0","event_data":{"mode":"block","area":"frontend","path":"/customer/account/login/"},"created_at":"2026-09-29 19:10:06","store_url":"https://example.com/","event_hash":"9f1c..."}
```

Log rotation is [configured on the server](USAGE.md#rotate-json-lines-logs).

## Watching the suite itself

- **Config changes.** HIGH `suite.config.changed` records changed `samjuk_security*` paths, old and new values, user and IP. Secrets and webhook URLs are redacted. Monitoring covers Admin saves, `bin/magento config:set`, `WriterInterface` and `saveConfig()`. It misses `config:set --lock-env`, which writes to `env.php`.
- **Module state.** A daily cron compares `app/etc/config.php` against the last snapshot. A
  `SamJUK_Security*`, `Magento_TwoFactorAuth`, `Magento_Csp` or `Magento_ReCaptcha*` module going
  from enabled to disabled or missing raises CRITICAL `suite.module.disabled`.
- **Heartbeat.** `samjuk_security_heartbeat` (every 15 minutes, `samjuk_security/heartbeat/schedule`)
  records a local timestamp and, when enabled, posts to the configured webhook URL.
  Configure the receiver to alert on missing heartbeats.
  A configured secret also signs these requests.

  ```json
  {"type":"heartbeat","timestamp":"2026-09-29T19:25:20+00:00","site":"https://example.com/","window_seconds":900,"counts":{"HIGH":2,"INFO":59,"LOW":2},"enforce_mode":"log","enforce_areas":["frontend"],"last_cron_run":"2026-09-29T19:10:00+00:00"}
  ```

- **Stale cron.** When the last heartbeat is more than two hours old, admins see a system message,
  and the next admin login raises HIGH `suite.cron.stale` (at most once a day).

The scorecard checks PHP against the suite minimum of 8.2.
Check compatibility with your Magento release separately.
An acknowledgement expires when a subsequent check passes or the finding changes.
A skipped check preserves the previous acknowledgement.

## security:health

Run `bin/magento security:health` after the first heartbeat and alert dispatch.
It exits 1 if a check fails.

Checks cover the master switch, module state, enforcement modes and areas, IP resolution, enabled channels, queue depth and age, retained cron records, scan history, table and list sizes and the last 1,000 events in the hash chain.
Channel failure counts cover queue entries created in the past 24 hours.

## Install secret

A data patch writes 32 random bytes (hex, encrypted) to `samjuk_security/general/install_secret`.
Suite modules read it with `SamJUK\SecurityBase\Model\Config::getInstallSecret()` for their HMACs,
with a fallback derived from the `env.php` crypt key if the stored value is missing.

## Randomised thresholds

The install secret supplies a 16-character hex seed (`samjuk_security/general/jitter_seed`).
`SamJUK\SecurityBase\Service\InstallJitter::jitter($key, $default)` adjusts each supported default by a fixed factor between 0.8 and 1.2.
Explicit settings override it.

Run `bin/magento security:config:effective` to see the default, factor, effective value and source.
Changing the seed in **Security Base > General Settings** recalculates defaults.
In Base it affects the alert cap, cap window and `samjuk_security/blocklist/log_throttle` (600 seconds, no Admin field).

## Content signatures

`SamJUK\SecurityBase\Service\ContentSignatures::scan($markup, $trustedHosts, $context)` returns
the skimmer and webshell markers found in a string (`<svg onload>`, `atob(`, `wss://`,
`RTCPeerConnection`, `sk_live_`, untrusted `<script src>`, and so on). Audit runs it over stored
content and CSP over browser reports and rendered payment pages. It has no Magento dependencies.

## Housekeeping

[Upgrading](../UPGRADING.md) drops retired metrics, GeoIP, globe, API log, baseline and hourly stats tables.
The Web API module keeps `samjuk_security_api_allowed_ips`.

Daily cleanup removes expired blocklist entries and sent, failed or cancelled alerts older than 30 days.
Event retention (`samjuk_security/retention/*_days`) defaults to 365 days for CRITICAL, 180 for HIGH, 90 for MEDIUM, 30 for LOW and 7 for INFO.
Zero keeps a severity indefinitely.

## CLI

| Command | Does |
|---|---|
| `security:config:effective` | Display configured and adjusted limits |
| `security:health` | Suite health, exit 1 on failure |
| `security:events:list` | Filtered event listing, `--json` for one object per line |
| `security:events:tail` | Follow new events |
| `security:events:verify` | Walk the hash chain |
| `security:events:cleanup` | Run or preview retention |
| `security:alert:test` | Send a test alert |
| `security:allowlist:add/remove/list` | Manage the allowlist |
| `security:blocklist:add/remove/list/import/export` | Manage the blocklist |
| `security:hardening:audit` | Hardening scorecard |

See [Contributing](../CONTRIBUTING.md) for test instructions.
