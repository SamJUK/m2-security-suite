# Configure Security Base

[First-run checks](../USAGE.md) · [Base reference](README.md)

## Verify the client IP

In **Stores > Configuration > Security Suite > Security Base > Client IP Resolution**, leave **Forwarded Header** at `none` for a direct connection.
Behind a proxy, enter only the addresses or CIDRs of the proxies you operate or trust, one per line.
Choose the header that the last proxy sets or sanitises.
For example, a store behind Cloudflare can use `CF-Connecting-IP` with [Cloudflare’s published ranges](https://www.cloudflare.com/ips/).
A load balancer may supply `X-Forwarded-For`.

In **Security > Security Events**, find two events from known, different networks.
Compare their recorded client addresses with the addresses you expect.
If both connections show the proxy address, check the trusted ranges and the header reaching PHP before enabling enforcement.

## Prepare the lists

Add your office networks under **Security Base > Allowlist > Admin / Office IPs** or use **Security > Allowlist**.
Include verified payment provider callback ranges before enabling REST enforcement.
The [Account Admin login allowlist](../m2-module-security-account/README.md#admin-ip-allowlist) applies a separate rule.

Run individual commands from the Magento root, substituting your own addresses.

```sh
bin/magento security:allowlist:add --value=203.0.113.0/24 --reason="Office"
bin/magento security:allowlist:list
bin/magento security:allowlist:remove --value=203.0.113.0/24
```

Start with **Blocklist Enforcement > Enforcement Mode** set to **Log**.
Review `blocklist.match` events for the selected areas before changing the mode to **Block**.

```sh
bin/magento security:blocklist:add --type=IP --value=198.51.100.7 --reason="Temporary restriction" --expires="+1 day"
bin/magento security:blocklist:list --type=IP
bin/magento security:blocklist:remove --type=IP --value=198.51.100.7
```

## Check the event history

```sh
bin/magento security:events:list --severity=high --since="-1 day" --limit=100
bin/magento security:events:list --type="blocklist.*" --module=base --json
bin/magento security:events:tail --severity=medium        # polls every 2s, Ctrl-C to stop
```

Use `=` for option values that start with a minus sign, for example `--since="-1 hour"`.

```sh
bin/magento security:events:verify            # whole log
bin/magento security:events:verify --last=1000
bin/magento security:events:verify --from-id=5000
```

Check any break against your off-host records.
Preview the effect of your [retention settings](README.md#housekeeping) before removing records.

```sh
bin/magento security:events:cleanup --dry-run
```

## Test delivery

For Discord, turn on **Enable Slack or Discord Alerts** under **Security Base > Alerting** and paste the Discord webhook URL into **Slack or Discord Webhook URL**.
Set **Discord Project** and **Discord Environment** to distinguish deployments in a shared channel.
For example, “Shop” and “Staging” appear as **Shop · Staging**.
A blank project uses the event’s store hostname, then the configured base URL host for tests and digests, then “Magento”.
A blank environment adds no label.

Save the settings and test with `--channel=slack`.
Discord shows up to 240 characters of the message.
The suite requests delivery confirmation unless the URL already specifies `wait`.
Open **Security > Security Events** for the full event.

Disabling the suite pauses automatic alerts, digests and outgoing heartbeats.
Pending alerts may resume when re-enabled.
Manual tests still run.

Configure a channel under **Security Base > Alerting**.
Check the destination before sending from **Security > Getting Started** or the CLI, which includes the hostname.

```sh
bin/magento security:alert:test                  # every enabled channel
bin/magento security:alert:test --channel=slack  # one channel, enabled or not
```

The CLI can target `email`, `slack`, `webhook` or `jsonl` explicitly, even when disabled.
Both Admin and CLI tests bypass the queue, thresholds and volume cap.
Confirm receipt and check `bin/magento security:health` separately for cron and queue health.

## Verify an incoming webhook

With a secret set (`samjuk_security/alerting/webhook_secret`), each request carries two headers.

- `X-Security-Timestamp`: Unix seconds
- `X-Security-Signature`: hex HMAC-SHA256 of `timestamp + "." + raw body`

Check the MAC over the raw bytes, before parsing, and reject stale timestamps.

```php
$body = file_get_contents('php://input');
$timestamp = $_SERVER['HTTP_X_SECURITY_TIMESTAMP'] ?? '';
$expected = hash_hmac('sha256', $timestamp . '.' . $body, $secret);

if (!ctype_digit($timestamp)
    || abs(time() - (int) $timestamp) > 300
    || !hash_equals($expected, $_SERVER['HTTP_X_SECURITY_SIGNATURE'] ?? '')
) {
    http_response_code(401);
    exit;
}
```

```python
import hashlib, hmac, time

def verify(secret: bytes, timestamp: str, body: bytes, signature: str) -> bool:
    if len(timestamp) > 12 or not timestamp.isascii() or not timestamp.isdigit():
        return False
    if abs(time.time() - int(timestamp)) > 300 or not signature.isascii():
        return False
    expected = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)
```

Event bodies have `"type": "security_event"`.
Heartbeats have `"type": "heartbeat"`.

## Rotate JSON Lines logs

Enable **JSON Lines Export** under **Security Base > Alerting**.
Use a plain filename under `var/log` and give your log collector access to it.
Check the [export format](README.md#json-lines-export) before forwarding sensitive records.
Configure rotation on the server, for example with this logrotate rule.

```
/var/www/html/var/log/security-events.jsonl {
    daily
    rotate 30
    compress
    copytruncate
}
```
