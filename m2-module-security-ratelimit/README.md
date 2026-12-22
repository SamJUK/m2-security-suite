# Rate limiting

`SamJUK_SecurityRatelimit` charges routed requests against Redis budgets per IP and network.
Cache hits before routing cost nothing.

[Set request budgets](USAGE.md) under **Stores > Configuration > Security Suite > Rate Limiting** (`samjuk_security_ratelimit/*`).
The module starts disabled.
When enabled, it defaults to Log mode with the honeypot on.

[Upgrading](../UPGRADING.md) removes the old `samjuk_security/ratelimit/*` settings.

## What does a request cost?

| Area | Route key |
|---|---|
| Storefront | Lowercase `frontname/controller/action` from Magento’s route or the rewrite target. Case and trailing slashes do not affect the cost. |
| REST | Lowercase path without store code. `/rest/default/V1/guest-carts/...` and `/rest/all/V1/guest-carts/...` share `rest/v1/guest-carts/...`. |
| GraphQL | `graphql` |

A `beforeValidate` plugin on `Magento\Framework\App\Request\CompositeValidator` charges storefront requests before CSRF and method validation.

Enter one `route=cost` per line.
The longest whole-segment prefix wins, including for child routes.
Unmatched routes use **Default cost** (1).
Zero skips the charge but an existing honeypot mark still applies.

| Selected default route | Cost |
|---|---|
| `catalogsearch/result` | 5 |
| `customer/account/createpost` | 8 |
| `customer/section/load` | 0.25 |
| `rest/v1/guest-carts` | 2 |
| `graphql` | 3 |

See the [full default cost map](etc/config.xml).

A valid signed JavaScript token halves the cost.
The storefront fetches it from `/srl/token` when the cookie is missing.
The cookie lasts one day and uses the name `c` plus nine hex characters derived from the installation secret.
The signature binds it to the IP.

## What happens over budget?

Each IP gets **Budget** units per **Window** (60 per 60 seconds).
Blank settings vary by up to 20% per installation.
A second bucket shared by the IPv4 /24 or IPv6 /48 holds eight times the budget.
Both refill continuously.

| Mode | Over budget | Honeypot IP |
|---|---|---|
| Log | request served, MEDIUM `ratelimit.request.limited` once per bucket per window | served, MEDIUM `ratelimit.request.honeypot_ip` |
| Block | `429` with `Retry-After` computed from the bucket's deficit | `403` |

**Block in** selects where the limiter can refuse requests.
Only the storefront is selected by default.
REST and GraphQL keep logging unless selected.
The [Base blocklist](../m2-module-security-base/README.md#blocklist-and-enforcement) enforces its own settings.

Refused requests still spend units, up to sixteen budgets in debt.
Repeated retries can prolong a refusal.

## Who is never limited?

The limiter and honeypot exempt unknown IPs and the [Base allowlist](../m2-module-security-base/README.md#allowlist).
The limiter also skips its own `srl/` routes.

[Check proxy settings](../m2-module-security-base/USAGE.md#verify-the-client-ip).
An unrecognised proxy can put many shoppers in one bucket.
A trusted proxy without a usable forwarded address can leave them exempt.

## What is the honeypot?

A hidden storefront link (`rel="nofollow"`) points to a path derived from the installation secret (16 hex characters).
Override `honeypot/slug` with 8–64 letters, digits or hyphens, starting with a letter or digit.
The route uses lower case.
An invalid path disables it.

Following the link returns 404 and marks the exact IP in Redis for **Block for** seconds (default 3600).
Everyone sharing that address is affected.

The first hit logs HIGH `ratelimit.honeypot.hit`.
Block mode also asks Base to list that IP for the same interval.
Both actions are limited to once per IP per ten minutes.

Daily cron (`53 5 * * *`) checks the default store’s `robots.txt`.
A missing line or failed fetch raises LOW `ratelimit.honeypot.robots_missing`.

## What if Redis is down?

The limiter requires Redis scripting.
A blank **Redis > Host** uses the default Redis cache connection in `env.php`, including its password.
A custom host uses the specified port and database (defaults 6379 and 0) without inheriting that password.

Connection and command failures allow requests through.
Connect and read timeouts are 0.5 seconds each.
The limiter retries after 30 seconds and, while the cache works, logs HIGH `ratelimit.backend.unavailable` at most hourly.

A separate logical database protects buckets from a cache database flush.
Databases on the same instance still share memory and eviction pressure.

## What does disabling the limiter change?

With **Enabled** set to **No**, the module stops charging requests and rendering its layout block.
The token endpoint returns 404 and the honeypot route becomes an ordinary missing page.
Review any remaining Base blocklist entries independently.
See the [contributor guide](../CONTRIBUTING.md) for test and Redis checks.
