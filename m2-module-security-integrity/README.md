# File integrity and uploads

`SamJUK_SecurityIntegrity` runs an hourly tripwire that checks writable directories without a baseline.
The daily scan compares watched files with an accepted manifest and reconciles Composer packages.
The upload filter checks files handled by `Magento\Framework\File\Uploader`.
Tripwire and upload checks start in log mode.

[Deploy and review changes](USAGE.md) · [Install](../README.md) · [Upgrade](../UPGRADING.md)

Configure **Stores > Configuration > Security Suite > Integrity** (`samjuk_security_integrity/*`).

Upgrading from the old File and Upload modules removes `samjuk_security_file_hash`, `samjuk_security_upload_scan`, `samjuk_security_upload_quarantine`, the `samjuk_security_scan_files` cron history and `samjuk_security_upload/*` settings.
Review the old `var/security/quarantine` directory separately. Setup leaves it intact.

## What does the tripwire look for?

Every hour (`7 * * * *`) it walks `pub/media`, `pub/static`, `var/report`, `var/log`, `var/tmp`,
`var/import`, `var/export` and `app/etc`.

| Match | Where | Severity |
|---|---|---|
| `*.php`, `*.php[0-9]`, `*.phtml`, `*.phar`, `*.pht`, `*.phpt`, `*.phps`, `*.pgif`, `*.cgi`, `*.pl`, `*.sh` | every directory above | CRITICAL `integrity.tripwire.hit` |
| `.htaccess`, `.user.ini` | every directory above | CRITICAL |
| `*.ini` | under `pub/` | CRITICAL |
| `<?php`, a short echo tag before code, `__HALT_COMPILER` or a leading `#!/` in the first 512 bytes | files up to 2 MB in `pub/media`, `pub/static`, `var/report` and `app/etc`, whatever the extension | CRITICAL |
| any file not in the expected list | `app/etc` | HIGH `integrity.tripwire.unexpected` |

The tripwire skips Magento’s expected `.htaccess` and `app/etc` files.
See [the exact list](etc/config.xml) under `tripwire/allowed`.
The manifest checks these files only if its own watch list includes them.

The tripwire reports matching symlinks and their targets without following them.
A linked root such as `pub/media` counts as unreadable and makes the scan incomplete.
One LOW event summarises skipped entries.
After 120 seconds the walk stops with HIGH `integrity.tripwire.timeout`.

Each path alerts every 24 hours until acknowledged.
Changed content or a file returning after removal alerts immediately.

Optional `quarantine` mode moves readable, unacknowledged regular files to `var/security_quarantine/<sha1>.bin` with mode `0600`.
The adjacent `<sha1>.json` records the original path, size, modification time and reason.

## What does the manifest cover?

`bin/magento security:integrity:baseline` records an HMAC-SHA256 (keyed with the suite's install
secret), size and mode for the configured files.

The [default manifest](etc/config.xml) covers these paths.

- PHP and XML in `app/etc`, public entry points and error pages, selected `.htaccess` and `.user.ini` files, and `bin/magento`.
- Composer manifests, lockfile, installed package list and autoload files.
- Selected PHP and template files under `vendor/magento` for framework, checkout, quote, payment, customer, web API, GraphQL and email.

Check **File Manifest > Files** against your deployment.
If the installation uses `vendor/mage-os`, add the corresponding paths there.
**Hash every PHP file under vendor/** adds `vendor/**/*.php`.
Measure scan time before expanding coverage.

The daily scan (`41 3 * * *`) reports every difference as drift and raises an event.

| Path | Changed | Added / removed |
|---|---|---|
| `app/etc/*`, any `.htaccess` or `.user.ini`, `index.php`, `pub/*.php`, `bin/magento`, `vendor/autoload.php`, `vendor/composer/autoload_*.php`, `ClassLoader.php` | CRITICAL | CRITICAL |
| PHP or phtml under `vendor/` | CRITICAL | HIGH |
| `composer.json`, `composer.lock`, `installed.json`, anything else | HIGH | HIGH |

Events are `integrity.file.changed`, `integrity.file.added` and `integrity.file.removed`.
The first 25 new drifts get individual events, followed by a single `integrity.file.drift_summary` for additional changes.
Discord groups new drift into one alert per scan at the highest severity.
It lists up to ten paths, with `+` for additions, `~` for changes and `-` for removals.
If both Composer files changed in this scan, the alert flags a possible deployment.
An unchanged pair stays quiet on later scans.
The Integrity Drift grid keeps every finding.

A change to modification time alone is ignored.
By default a scan leaves the baseline unchanged.
See [deploy and review changes](USAGE.md) for the optional Composer exception.

## What does package reconciliation check?

Each manifest scan also checks Composer packages.

| Finding | Severity | Event |
|---|---|---|
| `vendor/<vendor>/<package>` directory in neither `composer.lock` nor `installed.json` | CRITICAL | `integrity.package.unknown` |
| an autoload `files` entry (from `autoload_files.php` or `autoload_static.php`, read as text, never included) outside every installed package and the root `composer.json` | CRITICAL | `integrity.package.autoload` |
| package in `composer.lock` but not on disk (dev packages only when installed with dev) | HIGH | `integrity.package.missing` |
| package in `installed.json` but not in `composer.lock` | HIGH | `integrity.package.unlocked` |
| version differs between `composer.lock` and `installed.json` | HIGH | `integrity.package.version` |
| `*licen[cs]e*.php` under `vendor/` containing `eval(`, `base64_decode(`, `gzinflate(`, `str_rot13(` or `file_get_contents('http` | HIGH | `integrity.package.suspicious` |

Acknowledged package findings stay quiet until they change.
See Sansec’s [package research](https://sansec.io/research) and [licence-file findings](https://sansec.io/research/license-backdoor).

## What does the upload filter check?

A validation callback checks temporary files before `Magento\Framework\File\Uploader` moves them.
This includes media gallery, WYSIWYG, customer file attributes, theme and configuration uploads, catalogue import images and REST image uploads through its subclasses.

The filter checks each upload for the following.

- Blocked extensions (default `php,php3,php4,php5,php7,php8,phtml,phar,pht,phpt,phps,pgif,cgi,pl,sh,htaccess,ini,exe,dll,jsp,asp,aspx,shtml,svg,svgz`).
  Setting **Allow SVG** to **Yes** removes `svg` and `svgz` from this check.
- A PHP extension inside the name (`shell.php.png`) when the client name is known (`$_FILES`, or the REST uploader)
- `.png`, `.jpg`, `.gif` or `.webp` whose first bytes are no image format at all (a PNG named `.jpg` is fine)
- `<?php`, a short echo tag before code, or a PHAR stub in the first 64 KB
- `<script`, an `on*=` handler, `javascript:` or `<foreignObject` in SVG content
- A ZIP whose entries include PHP, `.htaccess`, `.user.ini` or `.phar/`

If the client filename was unavailable, the filter checks the stored name for a hidden PHP extension after the write.

| Mode | Result |
|---|---|
| `log` (default) | Allow the file and raise HIGH `integrity.upload.flagged`. |
| `block` | Raise HIGH `integrity.upload.rejected` and return “File type not allowed”. For a late match, remove the stored file first. |

Events include name, extension, detected type, reasons, size, destination, area, user type and ID.
Clean uploads produce no event. The filter skips CSV content matching.

## Command reference

| Command after `bin/magento` | Options | Effect |
|---|---|---|
| `security:integrity:tripwire` | `--acknowledge=PATH --note="reason"` | Walk now or acknowledge a path. A manual walk still runs in log mode when tripwire mode is off. Quarantine mode can move files. |
| `security:integrity:baseline` | `--paths='app/etc/config.php,vendor/magento/module-payment/**'` | Replace the baseline or refresh matching watched paths only. |
| `security:integrity:scan` | None | Compare the manifest and reconcile packages. |
| `security:integrity:drift` | `--open`, `--limit=50`, `--source=manifest`, `--source=tripwire` or `--source=package` | List changes, newest first. The default is 50 rows. |
| `security:integrity:drift` | `--acknowledge=ID --note="reason"` | Record a review decision. |

## What is not covered?

- Scans see only the local filesystem on the node running cron. Check other nodes, CDNs and object storage separately.
- The default manifest excludes `app/code` and `app/design`. Add them if deployed as code. Rebuild `generated/` from trusted sources after an incident.
- In-memory changes, OPcache, running processes, full-page cache and database changes fall outside these checks. [Audit](../m2-module-security-audit/README.md) watches selected database rows.
- Licence checks skip symlinked packages.
- Custom option uploads, direct filesystem writes and other code bypassing the framework uploader rely on subsequent scans of watched paths. The tripwire covers `pub/media/custom_options`.
- Compressed `svgz` content is outside the content checks.
