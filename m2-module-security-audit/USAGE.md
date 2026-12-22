# Review changes to a Magento store

Installation records INFO `audit.baseline.established` with counts by [watched type](README.md).
Verify this snapshot against a trusted deployment.

## Investigate a finding

From the Magento root, run a comparison and list the outstanding findings.

```sh
bin/magento security:audit:scan
bin/magento security:audit:drift --open
```

The scan shows new changes only.
Use `--open` to include earlier findings and `--type=cms_block` on either command to filter.
Keep `security:audit:drift --open --json` output private.

1. In **Security > Audit Drift**, open the newest finding for the entity.
2. Compare it with an approved action or release. For hashed content, compare the live row with a trusted copy.
3. Investigate unexpected changes before accepting them. If the row changes again, rescan and review the new finding.
4. Choose **Review / Acknowledge** and record who authorised the change and why. This requires `SamJUK_SecurityAudit::acknowledge`.

Audit checks the current state still matches the finding, updates the entity’s snapshot and closes its open findings.
INFO `audit.drift.acknowledged` records the administrator, IP and note.

## Review a deployment

Check the module map and scheduled jobs when a deployment adds, removes or disables modules.

```sh
bin/magento security:audit:scan --type=module_state
bin/magento security:audit:scan --type=cron_jobs
bin/magento security:audit:drift --open
```

Review individual findings where possible.
Only reset a whole type after verifying every entry, for example after extending **Extra config paths**.

```sh
bin/magento security:audit:baseline --type=config
```

Omitting `--type` accepts all current values.
Replacing a snapshot leaves open findings in place.

## Check apparently unchanged rows after an upgrade

Older installations could use configuration from an early setup write for the initial snapshot.
Updates preserve existing snapshots and open findings.
Compare any hash mismatch with a trusted backup and deployment history.
An empty field diff alone cannot establish that the stored data is correct.
