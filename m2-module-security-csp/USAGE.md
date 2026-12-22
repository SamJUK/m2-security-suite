# Collect storefront reports and review checkout scripts

Read the [CSP reference](README.md) for the report formats, alert thresholds and scan limits.

## Configure storefront reporting

1. In **Stores > Configuration > Security Suite > CSP and Payment Page Monitor**, check that the **CSP Report Receiver** is enabled.
2. Open **Stores > Configuration > Security > Content Security Policy (CSP) > Mode > Storefront Default > Report URI**.
3. Set the public storefront URL, for example `https://shop.example.test/security_csp/report/index`.
   Use the correct base URL for the relevant store view.
   Leave **Admin Default** separate because Admin URLs may include private paths and keys.
4. Save the configuration and check the storefront’s CSP and reporting headers.
   Review new origins under **Security > CSP Reports**.
   Check the source and the observed pages before acknowledging an origin.

## Run a payment page scan

Manual and scheduled scans can create guest carts.
Under **CSP and Payment Page Monitor > Payment Page Scan**, choose the paths and a product suitable for guest checkout.
Without a SKU the scanner looks for a visible, enabled, in-stock simple product without required options.
An invalid configured SKU can leave the cart empty and redirect checkout.

Run a manual scan from the Magento root.

```sh
bin/magento security:csp:inventory --scan
```

Check each route before enabling scheduled scans.
The first successful scan records a baseline for review.
Later scans compare with previous observations.
The command fails if any route fails or none run.

## Review and export the inventory

Open **Security > Payment Page Inventory** or list the items from the Magento root.

```sh
bin/magento security:csp:inventory
bin/magento security:csp:inventory --headers
```

Verify each source against the deployment and its business purpose.
**These commands approve items.**
Use `--approve` for script IDs and `--approve-baseline` for header and handler IDs.
Replace the example IDs, name and justification.

```sh
bin/magento security:csp:inventory --approve=38 --justification="RequireJS loader" --user=reviewer
bin/magento security:csp:inventory --approve-baseline=73 --justification="Core checkout CSP" --user=reviewer
```

Export the script inventory to a private location.

```sh
bin/magento security:csp:inventory --export=csv --output=var/payment-scripts.csv
```

The CSV contains up to 100,000 script rows with route, type, host, path or hash, preview, source, status, justification, approver, approval time, first seen and last seen.
Review headers and handlers separately with `--headers`.
The exporter prefixes cells starting with `=`, `+`, `-`, `@`, a tab or a carriage return with a quote.
