# Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
# SPDX-License-Identifier: OSL-3.0

"""Create a disposable Magento 2.4.9 project with a test-only Predis constraint."""

import json
import subprocess
import sys
from pathlib import Path

PRODUCT = "magento/product-community-edition"
VERSION = "2.4.9"
PREDIS = "predis/predis"


def prepare(directory):
    directory.mkdir()
    subprocess.run([
        "composer", "create-project", "--no-install", "--no-plugins", "--no-scripts",
        "--no-interaction", "--repository-url=https://mirror.mage-os.org/",
        "magento/project-community-edition", ".", VERSION,
    ], cwd=directory, check=True)
    manifest = directory / "composer.json"
    project = json.loads(manifest.read_text())
    product = json.loads(subprocess.check_output([
        "composer", "show", "--all", "--no-plugins", "--format=json", PRODUCT, VERSION,
    ], cwd=directory))
    if (project["require"][PRODUCT] != VERSION or product["name"] != PRODUCT
            or product["versions"] != [VERSION] or product["type"] != "metapackage"
            or product["requires"][PREDIS] != "^2.0"
            or any(product.get(key) for key in ("conflicts", "provides", "replaces"))):
        raise ValueError("The Magento requirements changed. Recheck the unmodified project first.")

    requirements = product["requires"]
    requirements[PREDIS] = "^3.8.2"
    project["repositories"].insert(0, {
        "type": "package",
        "package": {"name": PRODUCT, "version": VERSION, "type": "metapackage", "require": requirements},
    })
    manifest.write_text(json.dumps(project, indent=4) + "\n")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Pass a new directory for the disposable Magento project")
    prepare(Path(sys.argv[1]).resolve())
