# Migrating from a private preview

Skip this guide for a [fresh installation](README.md#installation).
The original 24-package suite and the eight-module preview now share one package, `samjuk/m2-security-suite`.
The table and settings changes below apply to the 24-package suite.

## Before running setup

Rehearse on a copy of the store first.
The upgrade drops tables, deletes retired settings and rewrites event history.
An existing storefront block switch can remain active.

1. Pause writes, queue workers and cron for the backup and migration window.
2. Back up the database, the previous release, Composer files, deployment configuration and any quarantine files.
   Check that the backup restores to a separate database before proceeding.
3. Record event counts, integration IP rules, blocklist entries and the previous enforcement settings.
   Export any retired history you need to keep.
4. Compare those records after setup and repeat setup on the rehearsal copy to confirm the patches run only once.

If verification fails, keep traffic and workers paused.
Restore the matching database, code, configuration and Composer lockfile together.
Rebuild generated files and caches, verify checkout and administration, then resume workers and traffic.
Changing the Composer version alone cannot restore dropped data.

## Which old package became which?

| Old package | Now in |
|---|---|
| `base` | `base` |
| `dashboard`, `hardening` | `base` |
| `trends`, `geomap`, `threejs` | removed (their tables are dropped by `base`) |
| `api-monitor` | `webapi` |
| `admin-user`, `role`, `integration`, `config`, `2fa-audit`, `cms`, `email`, `admin-audit` | `audit` |
| `file`, `upload` | `integrity` |
| `login`, `customer-account` | `account` |
| `carding`, `checkout-integrity`, `traffic` | `fraud` |
| `csp` | `csp` |
| `ratelimit` | `ratelimit` |
| `federation` | removed from the suite, not replaced |

## How do I upgrade?

Check `composer show --direct` for old suite requirements.
If the old preview or metapackage is listed, run `composer remove samjuk/m2-meta-security-suite --no-update`.
The new library replaces that name at the suite version so Composer cannot install both copies.
Remove each direct `samjuk/m2-module-security-*` requirement by its exact name with `composer remove --no-update`, including Federation if present.
Remove obsolete local path or artefact repositories for these packages.
The suite replaces its eight module packages at the suite version.
If another dependency still requires an old version, resolve that constraint before deployment.

If modules were installed in `app/code/SamJUK/`, move the old suite directories outside Magento after backing them up.
Build in a clean release directory with fresh `generated/code` and `generated/metadata` directories.
Reusing compiled dependency injection metadata from the previous release can prevent Magento CLI commands from loading after constructor changes.
The public version number is lower than the private release candidates.
Require the public 0.0.x range and review Composer's proposed changes before applying them.

```sh
composer require 'samjuk/m2-security-suite:~0.0.4' --no-update
composer update 'samjuk/m2-security-suite' 'samjuk/m2-meta-security-suite' 'samjuk/m2-module-security-*' --dry-run
composer update 'samjuk/m2-security-suite' 'samjuk/m2-meta-security-suite' 'samjuk/m2-module-security-*'
bin/magento setup:upgrade
bin/magento setup:di:compile
bin/magento cache:clean
```

Confirm the lockfile contains one suite package and all eight modules appear in `bin/magento module:status`.

## What does setup:upgrade do?

Each patch runs once. Base runs before Audit.

- Base creates the install secret and threshold seed, migrates blocklist enforcement, removes retired data and chains existing events.
  It writes directly to the database before Audit takes its snapshot, without raising `suite.config.changed`.
- Audit replaces the retired snapshots with [current baselines](m2-module-security-audit/README.md) and logs `audit.baseline.established` for each group.
- Integrity drops the old file and upload tables and records a file manifest.
- Account, Fraud and CSP remove their predecessors' tables.

Rate limiting keeps any existing `samjuk_security_ratelimit/honeypot/slug`.
Otherwise it derives the path from the install secret.

## Which settings carry over?

Carried over:

- Everything under `samjuk_security/general`, `alerting` and `retention` (base kept its paths).
  `network`, `allowlist` and `heartbeat` are new groups and start at their defaults.
- `samjuk_security/blocklist/enforce_ip=1` becomes `enforce_mode=block` on the storefront only.
  Admin, REST, SOAP and GraphQL enforcement stay off until you switch them on.
- Integration IP rules in `samjuk_security_api_allowed_ips` (the table is kept by `webapi`).
- The blocklist and the events log.

Deleted, so the new defaults apply:

- `samjuk_security_login/*`, `samjuk_security/customer_account/*`
- `samjuk_security_carding/*`, `samjuk_security_traffic/*`, `samjuk_security/checkout_integrity/*`,
  `samjuk_security/risk_engine/*`, `samjuk_security/guest_fraud/*`, `samjuk_security/refund_fraud/*`
- `samjuk_security_upload/*`, `samjuk_security/csp/*`, `samjuk_security/ratelimit/*`

Not read and left in `core_config_data`: `samjuk_security/api_ip_restriction/*` and the old
admin-user, role, integration, config, CMS, email and 2FA module settings. They do nothing; delete
them when convenient.

New controls start disabled or in monitoring mode. Recheck login blocks, order holds and fraud rules before enabling them.

## Which tables are dropped?

| Dropped by | Tables |
|---|---|
| `base` | `samjuk_security_metrics_daily`, `samjuk_security_metrics_hourly`, `samjuk_security_geo_cache`, `samjuk_security_api_log`, `samjuk_security_api_baseline`, `samjuk_security_api_hourly_stats`, `samjuk_security_globe_%` |
| `account` | `samjuk_security_login_attempt`, `samjuk_security_login_location`, `samjuk_security_admin_device`, `samjuk_security_account_activity` |
| `audit` | `samjuk_security_adminuser_hash`, `samjuk_security_role_hash`, `samjuk_security_integration_hash`, `samjuk_security_config_hash`, `samjuk_security_config_history`, `samjuk_security_cms_page_hash`, `samjuk_security_cms_block_hash`, `samjuk_security_email_hash` |
| `integrity` | `samjuk_security_upload_quarantine`, `samjuk_security_upload_scan`, `samjuk_security_file_hash` |
| `csp` | `samjuk_security_csp_violation`, `samjuk_security_csp_baseline` |
| `fraud` | `samjuk_security_carding_signature`, `samjuk_security_carding_attempt`, `samjuk_security_address_fingerprint`, `samjuk_security_checkout_integrity`, `samjuk_security_guest_order_tracking`, `samjuk_security_refund_tracking`, `samjuk_security_traffic_request`, `samjuk_security_traffic_baseline` |

Their `cron_schedule` rows go too. Carding signatures are not migrated: the old auto-generated
signatures could never match, and the new ones are HMACs keyed on the install secret. Re-add any
you need under Security > Fraud Signatures.

Federation's `samjuk_security_federation_queue` and `samjuk_security_federation_sync` are left
alone, because the public suite does not use them. Drop them by hand once federation is gone.

The old `var/security/quarantine` directory is also left alone. Review what is in it, then delete
it.

## What happens to the event history?

It stays. `samjuk_security_events` keeps every row, and old module names (`SecurityCarding`,
`security-hardening`) are rewritten to the short form (`carding`, `hardening`). The upgrade then
hash-chains the whole table. A row written before the upgrade is only as trustworthy as the
database was at that moment; from the upgrade on, `bin/magento security:events:verify` checks the chain.
Retention can leave gaps, so review those against your off-host records.

## What should I check afterwards?

```
bin/magento security:health
bin/magento security:config:effective
bin/magento security:integrity:scan
bin/magento security:hardening:audit
```

Then work through the first-run checklist in [USAGE.md](USAGE.md#first-run-checklist),
starting with trusted proxies. Do it before turning on any block mode.
