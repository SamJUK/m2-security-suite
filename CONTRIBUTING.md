# Contributing

[Report security issues privately](SECURITY.md).
For bug fixes, include a test that fails before the fix and a working case that passes throughout.
Update the affected module's reference and usage guide.

## Run the tests

Use Composer 2, Python 3.9 or later and PHP with Magento's extensions.
The test project installs Magento dependencies from the Mage-OS mirror and links to this checkout.

```sh
composer validate --strict
composer update -d .github/ci
.github/ci/vendor/bin/phpunit -c .github/ci/phpunit.xml
(cd .github/ci && php ../../scripts/check-plugin-signatures.php && php ../../scripts/check-xml.php)
.github/ci/vendor/bin/phpcs --standard=phpcs.xml --runtime-set ignore_warnings_on_exit 1 --report=summary
python3 scripts/check-docs.py
```

CI runs PHP 8.2, 8.3 and 8.4.
Coding standard errors fail the build. Warnings appear in the summary.
Each module has its own minimum line coverage in `scripts/coverage.py`.
To check it locally, run the following commands with Xdebug enabled.

```sh
XDEBUG_MODE=coverage .github/ci/vendor/bin/phpunit -c .github/ci/phpunit.xml --coverage-clover /tmp/security-coverage.xml
python3 scripts/coverage.py /tmp/security-coverage.xml
```

For changes to installation, cron, storage, GraphQL or Redis, [test on a disposable store](scripts/README.md) with external alerts disabled.

## Release the suite

1. Keep dependencies and autoload paths in the root manifest. Magento also reads each module's `composer.json` to check dependencies.
2. From a clean checkout, run `python3 scripts/check-package.py`. It compares the Git and Composer archives with the runtime files, installs the Git ZIP and checks all eight modules.
3. Rehearse a fresh install and an [upgrade](UPGRADING.md). Compare audit snapshot IDs, hashes and a known checkout result before and after.
4. Check the changelog and CI for the exact commit. Create one annotated version tag for the suite. Leave the version out of `composer.json`.
5. On first publication, submit the root repository to [Packagist](https://packagist.org/about) and enable GitHub updates.
6. Confirm the tag appears on Packagist and test a clean install from the distribution.
