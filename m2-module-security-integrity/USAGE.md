# Deploy and review file changes

Run these commands from the Magento root on each monitored filesystem.
See the [Integrity reference](README.md) for the default paths and schedules.

## Refresh a deployment baseline

Finish Composer installation, Magento setup, compilation and static content deployment.
If you have an existing manifest, compare it with the deployed files.

```sh
bin/magento security:integrity:scan
bin/magento security:integrity:drift --open
```

A missing manifest, unreadable monitored path or incomplete package check causes a non-zero exit.
Check the CLI user’s access to Composer metadata and vendor directories.
Verify files against a trusted build, including on first deployment.
Investigate unexpected changes before accepting anything.

```sh
bin/magento security:integrity:baseline
bin/magento security:integrity:scan
```

The baseline command records the actor and file count in `integrity.baseline.established` and leaves existing findings open.
Use `--paths='app/etc/config.php,vendor/magento/module-payment/**'` to update only matching watched files.

## Interpret a detected Composer deployment

A simultaneous change to `composer.lock` and `vendor/composer/installed.json` raises HIGH `integrity.deploy.detected`.

**Rebaseline vendor/ automatically on a composer deploy** defaults to **No**.
When enabled, a complete manifest read with both changes accepts the watched changes under `vendor/` and to `composer.json` and `composer.lock`.
Changes to the store entry points, `app/etc` and the root `.htaccess` still require review.

## Acknowledge a finding

Open **Security > Integrity Drift**.
Review the latest record for the path, choose **Review / Acknowledge** and explain the decision in a note.
This requires `SamJUK_SecurityIntegrity::acknowledge`.

| Source | Effect of acknowledging |
|---|---|
| Manifest | Accepts the current file state for this path and closes its open manifest changes. If the file changed again, scan and review the latest record unless the file has already returned to its baseline. |
| Tripwire | Marks the path as known and closes its open tripwire findings. A content change can trigger another alert. |
| Package | Closes the selected finding. Other findings on the same path stay open. |

The drift action records `integrity.drift.acknowledged` with the actor and note.
For an unexplained file, preserve the evidence and investigate before accepting it.
