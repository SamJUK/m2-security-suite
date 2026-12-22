# Configure API controls

Run the [suite checks](../USAGE.md) on a disposable store with your storefront and integrations.
See the [API reference](README.md) for rule defaults.

## Review inspector events

1. Open **Security > Security Events** and look for `webapi.inspector.*`.
   Match each event to the endpoint, caller type and application operation.
2. Run `bin/magento security:config:effective` from the Magento root to check the installation’s nesting depth and anonymous body limit.
3. Test a normal cart, a product with custom options and any uploads the storefront supports.
   Review unexpected matches before changing a rule from **Log** to **Block**.
4. In **Stores > Configuration > Security Suite > REST and GraphQL > Request Inspector**, change one rule at a time.
   Repeat the same valid requests and check both the HTTP status and the returned data.
   Restore **Log** if a valid operation fails.

An endpoint allowlist entry exempts that path from every inspector rule.
Review its scope before saving.
The integration IP check and guest cart order setting remain independent.

## Restrict integration addresses

1. [Verify the client IP](../m2-module-security-base/USAGE.md#verify-the-client-ip) behind any CDN or load balancer.
2. Compare `webapi.integration.new_ip` events with expected outbound addresses, including failover services.
3. Enter each IP or CIDR under **Security > Integration IP Allowlist**. Global rules apply to every integration.
4. In **Log** mode, review `webapi.integration.ip_denied` and confirm requests from every expected network succeed.
5. **Block** affects all integrations with active rules. Test each one and return to **Log** while investigating unexpected 403 responses.

## Check checkout compatibility

Test guest and signed-in checkout on each client.
Server-side storefronts and shared networks may put many shoppers behind one IP.

| Observation | Setting to review |
|---|---|
| HTTP 404 on the guest cart order route with `webapi.guest_cart_order.hit` | **Guest Cart Order Route > Mode** |
| `Too many carts` with `webapi.cart_velocity.exceeded` | **Cart Creation Velocity** |
| A legitimate query exceeds a limit while error details are enabled | Magento’s configured GraphQL limits and **GraphQL Limits** |
| HTTP 429 with a `Retry-After` header and `ratelimit.request.limited` | The separate [Rate Limiting module](../m2-module-security-ratelimit/README.md) |
