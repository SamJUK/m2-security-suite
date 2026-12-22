# Set request budgets

[First-run checks](../USAGE.md) · [Route costs, exceptions and response codes](README.md)

## Check the client IP and Redis

1. Verify the resolved IP from two connections.
   Include any server-side storefront or integration that sends requests from shared addresses.
2. Open **Stores > Configuration > Security Suite > Rate Limiting**.
   Choose the Redis connection and confirm that it supports scripting.
3. Run `bin/magento security:config:effective` from the Magento root to see the installation’s budget and window.
   Set explicit values if the store needs predictable limits.

## Set up the honeypot

1. Copy the `Disallow:` line under **Honeypot > Path**.
2. Add it under **Content > Design > Configuration > Search Engine Robots** or wherever you serve `robots.txt`. The module only reads the file.
3. Verify the published line on the default store view before enabling the link and after any path change. Leave the honeypot off if you cannot publish it.

## Review before blocking

1. Save **Mode** as **Log** and **Enabled** as **Yes**.
2. In **Security > Security Events**, resolve any `ratelimit.backend.unavailable` or `ratelimit.honeypot.robots_missing` events.
3. Review `ratelimit.request.limited` through peak traffic. Compare routes, IPs, networks and costs with normal activity.
4. Adjust costs and test search, cart updates, login and checkout before switching to **Block**.
5. On a disposable store, confirm over-budget requests return HTTP 429 with `Retry-After` and a fresh client gets the expected page. Test REST and GraphQL separately before adding them to **Block in**.

If legitimate traffic is refused, return to **Log** and check both the budget and **Security > Blocklist**.
Changing the mode does not delete a Base blocklist entry.
