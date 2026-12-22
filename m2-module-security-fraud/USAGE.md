# Review a flagged checkout

[Events and thresholds](README.md)
Complete the [first-run checks](../USAGE.md) before acting on an IP address.

## Trace an attempt

1. Open **Security > Security Events** and find the Fraud event around the time of the checkout.
2. Compare the channel, quote ID, payment method, time and rule with the order and the payment provider’s record.
   A submission error alone does not confirm a card decline.
3. Run `bin/magento security:config:effective` from the Magento root to compare the observed count and window with the active threshold.
4. Check whether several customers share the same address or network before changing an IP rule.
   If an order is on hold, check its status history for the detectors involved.

## Record a signature

1. Open the reviewed order and choose **Flag for Fraud**, or open **Security > Fraud Signatures**.
2. Choose a value that distinguishes this case.
   A shared email domain can match every customer at an organisation and requires separate confirmation.
3. Set an expiry of 1 to 365 days (default 30).
   Avoid personal data in the note.
4. Save and check for `fraud.signature.added`.
   Leave **Signatures > On a match** in log mode while checking the impact on genuine orders.
5. To remove a mistaken match, delete the signature from **Security > Fraud Signatures** and review any existing order holds separately.

## Test before blocking

Use a disposable store with a test payment method and external notifications disabled.
Check a normal order and the review case on each checkout your store uses.
Cancel test orders afterwards.

| Check | Expected observation |
|---|---|
| Successful guest checkout | A placed row with an order number and the expected REST or GraphQL channel |
| Sandbox submission failure | A failed row with a short exception class, without a gateway message |
| Signature in log mode | A matching order can complete and a new match raises `fraud.signature.match` |
| Signature in block mode | The matching attempt is refused and a different, unmatched checkout still completes |
| Eligible flagged order with holds enabled | A hold with a status comment and `fraud.order.held`, alongside an unflagged order that remains releasable |
| Coupon rule in block mode | A flagged IP receives the invalid-code response while a separate, unflagged client can still apply a valid coupon |

Restore the original mode if valid orders are refused and review any temporary entries in **Security > Blocklist**.
