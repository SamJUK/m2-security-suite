# Running the security suite

[Install the suite](README.md#installation) on a test store before following these steps.

## First-run checklist

Open **Security > Getting Started** in Admin.
The six checks leave settings and baselines unchanged.
The [Admin guide](m2-module-security-base/README.md#operational-health) explains the permissions, status labels and diagnostic download.

![Getting Started checklist in Magento Admin](docs/images/setup.png)

1. Check that Magento cron runs every minute.
   Allow the first heartbeat and alert dispatch to finish before running `bin/magento security:health`.
   A new installation reports both as failed until they have succeeded.
2. Set **Stores > Configuration > Security Suite > Security Base > Client IP Resolution** and add office IPs to the allowlist.
   Behind a proxy, confirm the resolved IP on two different connections before enabling enforcement.
3. Enable an alert channel, then send a test from Getting Started or run `bin/magento security:alert:test`.
   Check receipt at the destination.
   All channels start disabled.
4. Review `bin/magento security:audit:drift --open` and `bin/magento security:hardening:audit`.
   Check the baseline against a trusted deployment.
5. After compilation and static content deployment, run `bin/magento security:integrity:baseline`, then `bin/magento security:integrity:scan`.
   Repeat on each monitored filesystem.
   When Magento and the suite are installed together, Magento writes the installation date to env.php after the first manifest.
   Review that change against the deployment before refreshing the baseline.
6. Leave enforcement off while you review the events in Admin.
   Use `bin/magento security:config:effective` to see the installation's actual thresholds.

## What should I do on deployment?

Run the audit and integrity scans before accepting a new baseline.
Compare new modules, cron jobs and changed files with the release.
Investigate unexpected changes in **Security > Audit Drift** or **Integrity Drift** before refreshing a baseline.
The integrity scan exits non-zero if the manifest is missing, monitored paths are unreadable or package checks are incomplete.
Resolve read errors before updating the baseline.
The tripwire does the same on timeouts or unreadable paths.
A manual CSP scan fails if any route fails or no routes are configured.

```sh
bin/magento security:audit:scan
bin/magento security:audit:drift --open
bin/magento security:integrity:scan
bin/magento security:integrity:drift --open
bin/magento security:events:verify
```

## What leaves the store?

- Events can contain IP addresses, user agents, identifiers, change details and request excerpts.
  See [retention and data handling](docs/data-handling.md) before enabling exports.
- Critical alerts bypass the volume cap.
  Matching notifications are grouped for five minutes.
  Slack and webhook delivery for critical events can run synchronously by default.
  Email waits for cron.
- A configured heartbeat needs a receiver that alerts when it stops.
  Keep an independent copy of events off the store.
  Verification reports gaps separately because retention can remove rows.

## Investigating an alert

Open **Security > Security Events** and filter by module, time and severity.
Compare the affected entity with a trusted copy and check recent deployments.
For example, an unexpected CMS edit can appear in **Audit Drift** even if the next scan finds no further changes.
Record the reason for accepting a change or restore the expected content before closing the finding.

Use the [module guides](README.md#module-guides) for configuration, CLI options and examples.
See [upgrade and recovery](UPGRADING.md) before rolling back a release.

## Record a release

After a healthy rollout, run this once from a trusted release image with the same database and installation key as cron.

```sh
bin/magento security:deploy --revision="$IMAGE_REF" --environment=production --refresh=composer
```

Use an immutable image reference or commit for the revision.
The command records the revision, environment, CLI actor and updated paths in `suite.deployed`.
Omit `--refresh` to record the release alone.
Repeating the current revision and environment does nothing, even if you change the refresh option.
Rolling back to a different revision counts as another release.

The Composer option updates only watched files with an existing baseline.
It covers `composer.json`, `composer.lock`, `vendor/composer/installed.json`, `vendor/composer/autoload_classmap.php` and `vendor/composer/autoload_static.php`.
Verify the image before running it. The command trusts its filesystem and does not verify the image signature.
Missing or unreadable files in scope fail the command.
Open findings stay open for [individual review](m2-module-security-integrity/USAGE.md#acknowledge-a-finding).
