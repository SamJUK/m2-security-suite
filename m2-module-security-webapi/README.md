# REST and GraphQL

`SamJUK_SecurityWebapi` inspects API requests, tracks integration IPs and counts cart creation attempts.
[Configure API controls](USAGE.md) under **Stores > Configuration > Security Suite > REST and GraphQL** (`samjuk_security_webapi/*`).

Keep Magento patched.
If a guard fails, it logs a warning and lets Magento continue.

| Control | Initial setting | Available settings |
|---|---|---|
| Request inspector | Log | Off, log or block per rule |
| Guest cart order route | Off | Off, log or block |
| Integration IP allowlist | Log | Off, log or block |
| New integration source IP | Log | Off or log |
| GraphQL limits with error details | On | Yes or no |
| Cart creation velocity | Log | Off, log or block |

## Request inspector

The inspector decodes JSON, parses forms and query strings, and scans other bodies such as XML as raw text.
It also checks `Store`, `Content-Currency`, `User-Agent`, `Referer` and `X-Forwarded-Host`.

| Rule | Looks for | Related research or use case |
|---|---|---|
| `php_class_reference` | Namespaced class names with three or more segments (`Magento\Framework\DataObject`, `Aws\S3\S3Client`), a leading backslash (`\Laminas\Foo`), or a known vendor root (`GuzzleHttp\Cookie`, `Monolog\Handler`) | CosmicSting [CVE-2024-34102], SessionReaper [CVE-2025-54236], StyleSmuggler [CVE-2026-75650] |
| `serialized_object` | `O:n:"`, `C:n:"`, `a:n:{`, `__PHP_Incomplete_Class` | SessionReaper, generic deserialisation |
| `template_directive` | `{{var`, `{{block`, `{{config`, `{{template`, `{{depend`, `{{if`, `{{for`, `{{trans`, `{{widget`, `{{css`, `{{inlinecss`, `{{customvar`, `{{protocol`, `{{store`, `{{view`, `{{media`, `{{layout`, `{{skin`, `{{env`, `{{filter` | TrojanOrder [CVE-2022-24086] |
| `xml_entity` | `<!DOCTYPE`, `<!ENTITY`, `SYSTEM "`, `PUBLIC "` | CosmicSting |
| `php_code` | `<?php`, `<?=`, `#!/usr/bin/env php`, `__HALT_COMPILER(`. Additional PHP checks apply to decoded values under `base64_encoded_data` and recognised base64 strings of at least 1,024 bytes | PolyShell [APSB25-94], PHP in the `Store` header (StyleSmuggler) |
| `suspicious_keys` | Denylisted keys at any depth (default `customerRepository`, `delegatedStorage`, `session`, `sourceData`, `styles`, `__proto__`), and nesting deeper than the depth limit. Anonymous routes and guest GraphQL only | SessionReaper, StyleSmuggler `styles[...]` |
| `oversized_anonymous_body` | Anonymous body over the configured limit (nominally 256 KB) | payload stuffing, quote floods |

Each HIGH `webapi.inspector.<rule>` event records the rule, mode, method, path, client IP, caller type and a measurement or excerpt (up to 200 bytes).
Keys containing `password`, `passwd`, `token`, `key`, `secret`, `cvv` or `cc_number` trigger masking.
Paths and excerpts may still contain [personal data](../docs/data-handling.md).

**Bodies over 2 MiB receive only the anonymous size check.**
The remaining pattern and key checks are skipped.

### Where it hooks

| API | Checks | Inspector block response |
|---|---|---|
| REST | After `Magento\Webapi\Controller\Rest\RequestValidator::validate()`, check integration IP, guest cart order route, then inspector. Stop at the first refusal. | HTTP 400 `{"message":"Bad request"}`. Developer mode adds `"trace":null`. |
| GraphQL | Around `Magento\GraphQl\Controller\GraphQl::dispatch()`, resolve the caller from `Authorization` or treat as guest. | HTTP 400 `{"errors":[{"message":"Bad request"}]}` |
| SOAP | Excluded | None |

Async and bulk REST were tested in log mode only.
Customer calls are inspected.
Admin and integration requests often contain CMS markup, widget directives or serialised settings, so `inspector/inspect_trusted` defaults to off.

`inspector/path_allowlist` accepts one regular expression per line without delimiters.
Paths exclude the store code, for example `/V1/guest-carts/abc/items` or `/graphql`.
Invalid expressions are logged and skipped.

### False positives

- `A\B\C Trading` looks like a namespace. `Smith\Jones Ltd`, `Unit 4\5`, Windows paths and GraphQL newline escapes pass.
- A plain-text SVG doctype can trigger `xml_entity`. Base64 uploads receive PHP checks only.
- File options on a guest cart can nest eight levels. Extra extension attributes may exceed the depth limit (default 10, adjusted to 8–12).
- Large guest product options can exceed the body limit (default 256 KB, adjusted to 205–307 KB).

## Guest cart order route

`PUT /V1/guest-carts/:cartId/order` calls `GuestCartManagementInterface::placeOrder`.
Check its use separately from payment-information and GraphQL checkout.

`guest_cart_order/mode` defaults to `off`.
`log` records MEDIUM `webapi.guest_cart_order.hit` per call.
`block` hides the route with HTTP 404 `{"message":"Request does not match any route."}`.

## Integration IP allowlist

**Security > Integration IP Allowlist** requires `SamJUK_SecurityWebapi::integration_ips`.
Active rules for a named integration and global rules both apply.
Any match allows the call.
Without applicable rules an integration remains unrestricted.

REST and GraphQL use the authenticated integration ID from `UserContextInterface`.
This covers OAuth 1.0a and integration bearer tokens regardless of header case.
SOAP is excluded.

| Setting | Behaviour |
|---|---|
| `integration_allowlist/mode` | An unlisted address raises HIGH `webapi.integration.ip_denied` once per integration and IP per ten minutes. Block returns HTTP 403 `Forbidden`. |
| `integration_allowlist/new_ip_mode` | MEDIUM `webapi.integration.new_ip` on first use of an IP in 30 days, even without rules. |

Daily cron removes sightings older than 30 days from `samjuk_security_webapi_integration_ip_seen`.
Configured rules persist separately.

Saving validates addresses with `inet_pton` and clears cached rules.
Wildcards (`10.0.0.*`) and spaces (`1.2.3.4 /24`) are invalid.
IPv4-mapped IPv6 addresses are stored and matched as IPv4.
[Check proxy settings](../m2-module-security-base/USAGE.md#verify-the-client-ip) to avoid matching the CDN address for every caller.

### Coming from api-monitor

[Upgrading](../UPGRADING.md) from `samjuk/m2-module-security-api-monitor` keeps `samjuk_security_api_allowed_ips`.
Review and resave invalid legacy rules.
The suite ignores `samjuk_security/api_ip_restriction/*`.
Base drops `samjuk_security_api_log`, `samjuk_security_api_baseline` and `samjuk_security_api_hourly_stats`.

## GraphQL limits in developer mode

When `ExceptionFormatter::shouldShowDetail()` returns true, Magento skips its depth, complexity, field count, alias and introspection checks.
`graphql_guards/enforce_with_detail` restores those checks using Magento’s `QueryComplexityLimiter` settings, including `di.xml` overrides.

## Cart creation velocity

`Magento\Quote\Api\CartManagementInterface::createEmptyCart()` counts REST `POST /V1/guest-carts` and GraphQL `createEmptyCart` and `createGuestCart` once each.
The plugin also runs on SOAP (untested).
Admin and integration calls are excluded.

`cart_velocity/threshold` defaults to 30 carts per IP per fixed `cart_velocity/window` (600 seconds).
Offices and mobile carriers may share a counter.
Blank thresholds, windows and inspector size and depth limits vary by up to 20% per install.
Run `bin/magento security:config:effective` for actual values.

`cart_velocity/mode` uses cached counters.
Log records MEDIUM `webapi.cart_velocity.exceeded` once per IP per window.
Block refuses further carts with `Too many carts` (REST HTTP 400 or GraphQL `graphql-input`).

[Run the inspector and GraphQL checks](../CONTRIBUTING.md).

## Credits

Sansec documented these incidents in its research on
[CosmicSting fallout](https://sansec.io/research/cosmicsting-fallout),
[SessionReaper](https://sansec.io/research/sessionreaper),
[StyleSmuggler](https://sansec.io/research/stylesmuggler-0day),
[PolyShell](https://sansec.io/research/polyshell-mass-attack-wave).
The key denylist starts from the SessionReaper request filter described by
[Pentest-Tools](https://pentest-tools.com/blog/sessionreaper-cve-2025-54236-exploit).
For additional context, see Mark Shust’s [Magento PolyShell patch](https://github.com/markshust/magento-polyshell-patch).

[CVE-2024-34102]: https://nvd.nist.gov/vuln/detail/CVE-2024-34102
[CVE-2025-54236]: https://nvd.nist.gov/vuln/detail/CVE-2025-54236
[CVE-2026-75650]: https://nvd.nist.gov/vuln/detail/CVE-2026-75650
[CVE-2022-24086]: https://nvd.nist.gov/vuln/detail/CVE-2022-24086
[APSB25-94]: https://helpx.adobe.com/security/products/magento/apsb25-94.html
