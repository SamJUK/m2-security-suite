# Data handling

| Store | Data | Default lifetime |
|---|---|---|
| Base events | Event details, identifiers, IPs and user agents | Daily cleanup after 7, 30, 90, 180 or 365 days for INFO through CRITICAL respectively. Zero disables expiry for that severity. |
| Alert queue | Per-channel delivery payload | Finished and failed rows are removed after 30 days. |
| Audit and Integrity | Snapshots, file metadata, differences, actors and review notes | Retained separately from events. Review history needs an operator retention policy. |
| Account | Normalised customer email HMAC, domain, admin username, IP, user agent hash and outcome | 30 days by default. |
| Fraud | Attempt details including quote and order references, payment method, email HMAC, domain and IP | 90 days by default. Manual signatures have separate expiry dates. |
| Web API | Integration ID, IP and first and last sighting | Daily removal once the last sighting is more than 30 days old. Manually configured IP rules persist. |
| CSP | Sampled reports, origins, payment page inventory and approvals | Samples default to 30 days. Quiet origins expire after both the retention and new-origin windows. Review inventory separately. |
| Rate limiting | Redis counters, honeypot state and a browser token | Expiry depends on the configured window and block duration. |

Account and Fraud use the same customer email normalisation and install key.
Matching hashes can link records across both modules.
Treat these identifiers as personal data.
Avoid personal information in review notes and inspect example events before forwarding them.

Email, Slack and webhooks deliver selected events to their configured recipients.
JSON Lines writes all events locally and needs operator-managed rotation.
Downstream copies, database backups and previously recorded gateway messages need separate handling.
The opt-in breached-password lookup sends a short hash prefix to Pwned Passwords.
The scheduled CSP scan makes storefront requests and can create a guest cart.

Before uninstalling, stop forwarding, preserve required records and decide which stored data to remove.
Disabling a module can also stop its scheduled cleanup.
