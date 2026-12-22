# Configure account controls

[First-run checks](../USAGE.md) · [Account events and controls](README.md)

## Check the limits on this installation

```sh
bin/magento security:config:effective
bin/magento security:events:list --module=account --since="-1 day"
```

Compare successful and locked attempts with shared network traffic, reset campaigns and integrations before changing limits.
[Base enforcement](../m2-module-security-base/README.md#blocklist-and-enforcement) determines where IP blocks apply.

## Restrict new Admin logins

1. Confirm the client IP from two connections using the [proxy checks](../m2-module-security-base/USAGE.md).
2. In **Stores > Configuration > Security Suite > Accounts and Logins > Admin IP Allowlist**, set **Mode** to **Log**.
3. Enter one IPv4 address, IPv6 address or CIDR per line under **Allowed IPs and ranges**.
   Include the networks used by administrators and Admin token clients.
4. Check **Security > Security Events** for `account.admin.ip_denied` before choosing **Block**.

Admin prevents you excluding your current IP unless you select **Save even if it locks me out**.
The CLI skips that check.
To recover access, restore monitoring from the Magento host, then correct the list.

```sh
bin/magento config:set samjuk_security_account/admin_allowlist/mode log
bin/magento cache:clean config
```

## Add country comparisons

Install the optional reader from the Magento root.

```sh
composer require maxmind-db/reader
```

Under **Accounts and Logins > Admin Logins**, enable **New network** and enter the absolute path to a local MaxMind GeoLite2 or GeoIP2 Country `.mmdb` file in **GeoIP country database**.
Make sure PHP can read the file on each application host.
The lookup stays local.
The first successful login from a known country establishes history for later comparisons.
