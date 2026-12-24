# Magento 2 Security Suite

> **Experimental · 0.0.x**
> This is an early public release. Try it on a test store before you rely on it.
> Keep Magento patched and leave blocking off until you've checked the events against real traffic.

See which admin changed a CMS block, when a file changed on disk or why checkout attempts spiked.
Eight Magento modules share one Admin dashboard, event log and set of alert channels.

![Security dashboard showing module settings, cron health and recent changes](docs/images/dashboard.png)

## Installation

You'll need PHP 8.2 or later, a compatible Magento installation and working cron.
If you used a private preview, [read the migration guide](UPGRADING.md) first. Setup can delete old data.

From the Magento root, install all eight modules together.

```sh
composer require 'samjuk/m2-security-suite:~0.0.4'
bin/magento setup:upgrade
bin/magento setup:di:compile
bin/magento cache:clean
```

Deploy static content for your locales, then open **Security > Getting Started**.
Follow the [first-run checklist](USAGE.md#first-run-checklist) and check [what gets stored](docs/data-handling.md) before forwarding events.

We tested Mage-OS 4.2.0 and Magento Open Source 2.4.9 on PHP 8.4.
The Magento test used [Predis 3 in a disposable project](scripts/README.md#rehearse-magento-open-source-249-with-predis-3) because Composer blocked the default dependency.
The suite does not change your Redis client.

## Module guides

| Module | What it monitors |
|---|---|
| [Base](m2-module-security-base/README.md) | Events, alerts, cron, client IPs and access lists. Required by all modules. |
| [Audit](m2-module-security-audit/README.md) | Admins, permissions, integrations, configuration, content, cron jobs and installed modules. |
| [Integrity](m2-module-security-integrity/README.md) | Files, Composer packages, uploads and writable directories. |
| [Account](m2-module-security-account/README.md) | Logins, registrations and password resets. |
| [Web API](m2-module-security-webapi/README.md) | Integration IPs, REST, GraphQL and guest carts. |
| [Fraud](m2-module-security-fraud/README.md) | Checkout attempts, payment failures and cart reuse. |
| [CSP](m2-module-security-csp/README.md) | Browser reports and optional payment page scans. |
| [Rate limiting](m2-module-security-ratelimit/README.md) | Request volume by route. Requires Redis and starts disabled. |

## Limits

- Magento cannot see traffic served at the edge or failures handled entirely by a payment provider.
- Scans trust the initial baseline. Changes reversed between scans can go unnoticed. File checks cover only the node running the scan.
- The payment page scan reads anonymous HTML and headers on the default store view. It can create a guest cart. It does not run JavaScript or certify compliance.
- Audit does not support staged CMS versions in Adobe Commerce.

[Contributing](CONTRIBUTING.md) · [Report a security issue privately](SECURITY.md) · [OSL-3.0 licence](LICENSE)

The request checks draw on [Sansec's research](https://sansec.io/research) and [Freento's documentation of the guest cart order route](https://github.com/Freento/DisableCartsEndpoint).
