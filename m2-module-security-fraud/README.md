# Checkout and card testing

`SamJUK_SecurityFraud` records a placement attempt before payment when the checkout calls `QuoteManagement::placeOrder`.
Other flows can first appear on submission failure or completion.
The module starts in log mode with order holds disabled and no saved signatures.

[Review a checkout](USAGE.md) · [Install](../README.md) · [Upgrade](../UPGRADING.md)

Configure **Stores > Configuration > Security Suite > Checkout and Card Testing** (`samjuk_security_fraud/*`).
Internal hook errors go to `system.log` and checkout continues.

Upgrading from Carding, Checkout Integrity or Traffic drops their settings, tables and cron history.
Existing `samjuk_security_events` rows remain.

## Where attempts are captured

One table, `samjuk_security_fraud_attempt`, one row per placement attempt.

| Channel (`channel`) | Entry point | Hook |
|---|---|---|
| `rest` | Luma checkout, `POST /V1/guest-carts/:id/payment-information`, `/V1/carts/mine/payment-information`, the guest `PUT /V1/guest-carts/:id/order` route | before-plugin on `QuoteManagement::placeOrder` |
| `graphql` | `placeOrder`, `setPaymentMethodAndPlaceOrder` | same plugin |
| `soap` | the SOAP equivalents of the REST routes | same plugin (not run live) |
| `web` | PayPal Express, multishipping, legacy onepage | `checkout_submit_all_after` on success or `sales_model_service_quote_submit_failure` on submission failure |
| `admin`, `cli` | admin order create, importers calling `QuoteManagement::submit` | `checkout_submit_all_after` records `placed`, excluded from storefront counts |

### Attempt outcomes

| Outcome | Meaning |
|---|---|
| `attempted` | No submission result. Early validation errors such as a locked cart leave this status and still count towards attempt totals. |
| `failed` | Magento reported a submission exception. `failure_class` stores its short class name. Older rows may retain gateway messages until cleanup. |
| `placed` | Magento saved the order. `order_increment_id` holds its number. |
| `blocked` | The module refused the placement. `failure_class` identifies the rule. |

### Stored data

Rows include quote ID, masked guest cart ID, customer ID, email HMAC and domain, IP and prefix (/24 or /48), user agent SHA-256, payment method, total, currency, outcome, channel and time.
There are no fields for card number, security code or expiry.
Daily cleanup removes rows after `general/retention_days` (default 90).

Fraud and [Account](../m2-module-security-account/README.md) produce the same email HMAC using the installation secret.
Both lowercase addresses, strip `+tags` and remove Gmail dots.

## Detectors

Detectors count storefront attempts.
After a rule fires, the same key has a cooldown of one rule window.
Store-wide rules each pause for an hour.
Blank thresholds and windows vary by up to 20% per installation.
Run `bin/magento security:config:effective` to see the active values.

| Event | Severity | Counted on | Key | Default |
|---|---|---|---|---|
| `fraud.cardtest.ip` | HIGH | failure | IP | 5 in 15 min |
| `fraud.cardtest.email` | HIGH | failure | normalised email | 5 in 1 h |
| `fraud.cardtest.quote` | HIGH | failure | cart | 3 in 1 h |
| `fraud.cardtest.global` | CRITICAL | failure | store | more than max(20, 5 x the 7-day average) failures in 5 min |
| `fraud.cardtest.ratio` | CRITICAL | failure | store | at least 10 attempts in 15 min and more than 70% failed |
| `fraud.velocity.ip` | MEDIUM | attempt | IP | 15 in 1 h |
| `fraud.velocity.emails` | HIGH | attempt | IP | 5 different emails in 1 h |

Global and ratio rules only log.
The daily job (`47 3 * * *`) updates the seven-day average of failures per five minutes.
The ratio includes attempts without a final result.

### Blocking a placement

In block mode, a triggered IP, cart or email rule refuses subsequent matches before payment for `general/block_ttl` seconds (default 3600).
Switching from log to block within this period also activates earlier matches.
REST returns HTTP 400 and GraphQL returns `errors` with “Unable to place the order. Please contact us.”

Configure trusted proxies in [Base](../m2-module-security-base/README.md) first.
IP rules skip unresolved addresses and trusted proxies.
In block mode they also request a Base block for the same period.
Base excludes allowlisted, admin, trusted proxy and private addresses.
An IP exemption leaves cart, email and signature checks active.

Optional `general/deactivate_quote` disables refused carts.
A false positive on a shared IP can cost a customer their basket.

Flushing the cache clears triggered rules, payment and coupon counters and alert throttles.
The attempt table and Base blocklist persist.

## Holding flagged orders

With `hold/enabled` on, a flagged IP, email or cart can put a saved storefront order on hold if `Order::canHold()` permits it.
Payment saves, coupon guesses and signature matches can count even in log mode.
The window is `hold/lookback` seconds (default 3600).

Payment may already be authorised.
A hold adds a status comment naming the detectors and raises HIGH `fraud.order.held`.
Review the order before choosing **Unhold**.

## Payment detail saves

Ten saves by one IP or cart in ten minutes raise MEDIUM `fraud.payment_info.velocity` (log only).
A plugin on `PaymentMethodManagementInterface::set` counts once per request in cache.
It covers REST `payment-information`, `set-payment-information` and `selected-payment-method`, plus GraphQL `setPaymentMethodOnCart`.

Check the payment provider for browser-side declines that never reach Magento.

## Coupon guessing

MEDIUM `fraud.coupon.guessing` when one IP tries 10 different invalid coupon codes in an hour, on
the Luma cart page (`checkout/cart/couponPost`), REST `PUT .../coupons/:code` and GraphQL
`applyCouponToCart`. Retrying the same code does not count. Codes are held only as a truncated
HMAC in the cache for the window, never in plain text.

In block mode, further attempts from that IP receive Magento’s usual invalid-code message for the configured window after the rule fires.
This also applies to valid codes.
An allowlisted IP is exempt from this refusal.
The coupon form can also use Magento reCAPTCHA (`recaptcha_frontend/type_for/coupon_code`).

## Signatures

An administrator creates each signature from an order or the signature grid.
A billing or shipping match raises HIGH `fraud.signature.match` once per hour for the same cart and signature set.
With `signatures/mode = block`, the checkout also fails before payment.

| Type | Canonical value |
|---|---|
| `email_domain` | domain after the `@`, lowercase |
| `address_hash` | street lines, postcode without spaces, country code, lowercase, whitespace collapsed |
| `phone_hash` | digits only |
| `name_address_hash` | first and last name, then the address as above |

The flag form shows the values but submits only the selection.
The server recomputes each value from the order and stores its HMAC using the install secret.
The grid shows the first 12 characters.
There are no card-derived signatures.

Grant `SamJUK_SecurityFraud::signatures` to view the grid and `SamJUK_SecurityFraud::signatures_manage` to add, delete and flag orders.
Additions and deletions log INFO events with the administrator’s username.
Deletion requires POST.

## Related controls

- Check the payment provider’s fraud tools for card reputation, 3DS and payment risk scores.
- Magento’s order backpressure settings live under `sales/backpressure/*` and use a Redis request logger.
- Check the hardening scorecard for backpressure and `recaptcha_frontend/type_for/place_order`.
- The [Web API module](../m2-module-security-webapi/README.md) covers guest cart creation and the separate guest cart order route.
- Compare the email, cart, global and ratio rules when a pattern spans multiple IPs.
