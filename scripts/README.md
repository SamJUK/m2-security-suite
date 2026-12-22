# Store integration tests

Use a disposable Magento Open Source or Mage-OS store with no external alert destinations.
[Install the suite](../README.md#installation) and run these commands from the Magento root, replacing the checkout path.

```sh
php /path/to/m2-security-suite/scripts/check-install.php --disposable-store
bin/magento security:events:verify
bin/magento security:audit:scan
bin/magento security:integrity:scan
```

Keep all eight modules enabled, audit settings at their defaults and alert channels off.
The checks cover snapshots, stale reviews, permissions, scoped payment settings, checkout windows, file changes, CSP approvals, blocklist imports, alert delivery and retention.
Database fixtures roll back, but logs, caches and counters may persist.

Magento and Mage-OS can update `app/etc/env.php` after setup records the manifest.
[Review the change before refreshing the baseline](../m2-module-security-integrity/USAGE.md#refresh-a-deployment-baseline).
Scan again to confirm there are no new changes and existing findings stay open.

Run the runtime check separately on a disposable store with Magento GraphQL and an isolated Redis instance on 127.0.0.1 port 6379, database 0.

```sh
php /path/to/m2-security-suite/scripts/check-runtime.php --disposable-store
```

It dispatches a store configuration request through Magento’s GraphQL controller in process and checks token accounting and sampling using expiring Redis keys.

## Rehearse Magento Open Source 2.4.9 with Predis 3

Use a new disposable project with PHP 8.4, Composer 2 and Python 3.
Try the standard Magento installation first.
Magento 2.4.9 requires Predis 2.x, which Composer blocked on [the Predis advisory](https://github.com/predis/predis/security/advisories/GHSA-8hxw-46gv-qcm9).
If this is the blocker, use the following compatibility check from the suite checkout.

```sh
suite="$(pwd)"
python3 scripts/prepare-magento-249.py ../magento-249-test
cd ../magento-249-test
composer install --no-dev
composer config repositories.samjuk-security path "$suite"
composer require 'samjuk/m2-security-suite:@dev' --update-no-dev
composer audit --locked
```

The helper creates a new project from the Mage-OS mirror.
It copies Magento's product metapackage requirements into a project-local package repository and changes only the Predis constraint to `^3.8.2`.
Composer still checks advisories and records the actual client version.
The override shadows the upstream product metadata, so never deploy this manifest or lockfile or reuse the project for another Magento version.
This checks compatibility with an amended dependency set.
The suite itself has no Predis override.

Install Magento on an empty database, compile dependency injection and run both store checks above.
Use the same isolated Redis server for the cache test.
Run the first command with the native Redis extension loaded and the second with a PHP configuration that omits only that extension.

```sh
php /path/to/m2-security-suite/scripts/check-cache.php --disposable-store phpredis
PHP_INI_SCAN_DIR=/path/to/conf.d-without-redis php /path/to/m2-security-suite/scripts/check-cache.php --disposable-store predis
```

The test checks the selected driver, rejects filesystem fallback, reads a saved value through a second connection and checks tag membership and removal.
Repeat the installation with a copy of the generated Composer files in a second disposable Magento project on a fresh database.
Use `composer install --no-dev` there and confirm the lockfile stays unchanged.
