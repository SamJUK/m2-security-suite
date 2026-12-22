# Audit drift

`SamJUK_SecurityAudit` compares the current database and module state with a snapshot of accepted values.
A difference without a matching Magento save opens a finding in **Security > Audit Drift**.
[Investigate a finding](USAGE.md) · [Install](../README.md) · [Upgrade](../UPGRADING.md)

Configure **Stores > Configuration > Security Suite > Audit** (`samjuk_security_audit/*`).

## What is watched?

| Type | Source | Drift severity |
|---|---|---|
| `admin_user` | `admin_user` (username, email, names, `is_active`, password, `rp_token`, `rp_token_created_at`, `lock_expires`, `interface_locale`) plus the user's role from `authorization_role` | CRITICAL |
| `acl_role` | Group names from `authorization_role`, grants from `authorization_rule` and member IDs | CRITICAL |
| `integration` | `integration` row, its `oauth_consumer`, its access tokens and its ACL (the `U` role with `user_type` 1) | CRITICAL |
| `oauth_token` | every `oauth_token` row with `type = 'access'`, with or without an integration | CRITICAL |
| `tfa_user_config` | `tfa_user_config` per admin (empty when Magento_TwoFactorAuth is disabled) | CRITICAL |
| `config` | `core_config_data` rows matching the patterns below, keyed `scope\|scope_id\|path` | HIGH |
| `cms_block` | `cms_block` (identifier, title, `is_active`, content) plus store IDs from `cms_block_store` | HIGH |
| `cms_page` | `cms_page` (identifier, title, `is_active`, layout, content heading, content, `layout_update_xml`, `custom_layout_update_xml`, `layout_update_selected`, custom theme and dates) plus store IDs | HIGH |
| `layout_update` | `layout_update` (handle, xml, sort order) plus its `layout_link` rows as `store_id/theme_id`, with `/temporary` for `is_temporary` | HIGH |
| `widget_instance` | `widget_instance` (type, theme, title, store IDs, parameters, sort order) plus its `widget_instance_page` rows and their layout update IDs | HIGH |
| `email_template` | `email_template` (code, subject, text, styles, type, sender name and email, `orig_template_code`) | HIGH |
| `cron_jobs` | Instance, method, schedule and config path for each `group/job_code` | CRITICAL |
| `cron_schedule_unknown` | `job_code` values in `cron_schedule` that no cron configuration defines | CRITICAL |
| `module_state` | the `modules` map in `app/etc/config.php`, one entity per module | CRITICAL |

[Content signature matches](#content-signatures) raise severity to CRITICAL.
Audit ignores `admin_user.logdate`, `lognum`, `failures_num`, `first_failure`, `modified`, `reload_acl_flag` and `extra` because routine logins and Admin actions change them.

### Watched configuration

The [default SQL LIKE patterns](etc/di.xml) cover checkout, payment, design, email, Admin, customer authentication, API, storage, cron, developer and suite settings.
Extend the list under **Audit > Drift Handling > Extra config paths**.

For cron, Audit combines module `crontab.xml` files with default-scope `crontab/<group>/jobs/...` rows via Magento’s converter.
It reads those rows directly, so the scan can flag a database change before Magento refreshes its configuration cache.
Removed modules can leave entries in `cron_schedule_unknown`.

### What a snapshot stores

Audit stores a keyed hash (HMAC) and length for CMS content, the XML in `layout_update`, widget parameters and email template text and styles.
Inspect the original row for the actual change.
CMS page layout XML fields remain readable in the snapshot.

Audit also hashes passwords, reset tokens, consumer keys and secrets, access tokens, `encoded_config`, encrypted settings and values on sensitive config paths.
It decrypts fields that Magento re-encrypts on save before comparing them.
Changing the installation secret changes every HMAC.

## How changes become findings

By default, **Accept changes made through Magento** updates the snapshot on a recognised save.
Audit records an `expected` row with the actor (admin ID, username, IP and channel) and emits INFO `audit.<type>.changed`.
Base already emits `suite.config.changed` for `samjuk_security*`, so Audit skips the duplicate event.
Turn off automatic acceptance to require review.

If the row already differs before a save, Audit records the earlier change first.
Further saves leave that entity’s snapshot alone while findings remain open.

Every 15 minutes, `samjuk_security_audit_scan` compares each provider with its snapshot.
Adjust the schedule under **Audit > Drift Scan**.
An addition, edit or deletion outside the hooks opens a finding and emits `audit.drift.detected` with the affected fields.
An unchanged finding stays open without another alert.
A subsequent change, including a reversal, opens a new finding relative to the previous one.

### Magento save hooks

| Entity | Hook |
|---|---|
| Admin user | `admin_user_save_before` and `_after`. Plugins on the user resource handle `delete`, `deleteFromRole`, `lock`, `unlock` and `updateFailure`. |
| Roles and permissions | `authorization_roles_{save,delete}_{before,after}` and `Rules::saveRel` |
| Integration, consumer, token, 2FA | Resource `save` and `delete`, plus `Token::deleteExpiredTokens` and `cleanOldAuthorizedTokensExcept` |
| Configuration | `config_data_{save,delete}_{before,after}`, `saveConfig` and `deleteConfig`. Covers Admin, design settings, `config:set`, `WriterInterface` and default-scope cron jobs. |
| CMS blocks and pages | `cms_block_*` and `cms_page_*` save and delete events |
| Widgets | `widget_widget_instance_*` also captures rebuilt layout rows without separate events |
| Email templates, layout updates and links | Resource `save` and `delete`, including theme copies and deletions |
| Cron schedule and module state | Scheduled scans only |

To add a type, implement `SamJUK\SecurityAudit\Api\SnapshotProviderInterface` and register it in the `providers` argument of `SamJUK\SecurityAudit\Service\Registry`.

## Content signatures

Audit scans new and changed CMS content, layout updates, widgets, email templates and `design/head/*` or `design/footer/*` settings.
It checks raw and entity-decoded markup using the same `ContentSignatures` service as [CSP](../m2-module-security-csp/README.md).
Store base URLs are trusted.
Add other hosts under **Audit > Content Signatures**, one per line.
Each entry includes subdomains.

A match lists the signatures on the finding.
Even an automatically accepted save can raise CRITICAL `audit.content.flagged` alongside its INFO event.

| Signature | Matches |
|---|---|
| `external_script` | `<script src>` from an untrusted host, or `data:`, `blob:` and `javascript:` sources |
| `iframe` | `<iframe>` with no `src`, or one loading from an untrusted host |
| `svg_onload`, `onerror` | `<svg ... onload=`, `onerror=` |
| `atob`, `function_constructor`, `eval`, `unescape`, `from_char_code` | `atob(`, `Function(`, `eval(`, `unescape(`, `String.fromCharCode` |
| `websocket`, `webrtc` | `wss://` or `new WebSocket(`, `RTCPeerConnection` |
| `stripe_secret_key` | `sk_live_` |
| `document_write` | `document.write(` |
| `hex_escapes` | eight or more `\xNN` escapes in a row |
| `base64_blob` | a base64 run over 200 characters, ignoring raster image data URIs |
| `php_tag` | `<?php` or `<?=` |
| `media_php_url` | a `.php`, `.phtml` or `.phar` URL under `/media/` |
| `email_filter_directive` | `{{var` or `{{block` calling `getTemplateFilter` or `filter(` in email templates |

## Commands

| Command | Effect |
|---|---|
| `security:audit:scan [--type=admin_user]` | Compare current values with the snapshot and report newly detected changes. Exit code zero means the scan completed, even if it found changes. |
| `security:audit:drift [--open] [--type=config] [--limit=50] [--json]` | Read recorded findings, newest first. JSON output includes before, after and diff fields, one object per line. |
| `security:audit:baseline [--type=config]` | Accept current values for the given type, or **all types** if omitted. Emits HIGH `audit.baseline.reset` and leaves existing findings open. |

## Coverage limits

- Scans miss changes reversed between runs outside Magento’s hooks. Check the Base heartbeat and the last Audit scan.
- The initial snapshot accepts existing content without scanning it for signatures. Verify it against a trusted deployment.
- A hash mismatch can indicate tampering. Someone with database access and the install secret could rewrite both the snapshot and its hash. Keep independent backups and off-host events.
- Audit covers database settings and persisted access tokens. Check file overrides in `env.php` and `config.php`, stateless credentials and grid exports separately.
- Database layout changes, including checkout handles, remain HIGH unless a signature matches. Use [Integrity](../m2-module-security-integrity/README.md) for template and layout files under watched paths.
- Adobe Commerce staged CMS versions sharing a block or page ID are unsupported.
