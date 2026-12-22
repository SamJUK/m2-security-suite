# Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
# SPDX-License-Identifier: OSL-3.0

"""Compare Git and Composer distributions and load the packaged modules in a clean project."""

import json
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
NAME = "samjuk/m2-security-suite"
MODULES = ("Account", "Audit", "Base", "Csp", "Fraud", "Integrity", "Ratelimit", "Webapi")
VERSION = "0.0.2"


def run(*command, cwd=ROOT):
    subprocess.run(command, cwd=cwd, check=True)


def runtime_files():
    expected = {"LICENSE", "NOTICE", "composer.json"}
    for name in MODULES:
        module = ROOT / ("m2-module-security-" + name.lower())
        for path in module.rglob("*"):
            rel = path.relative_to(module)
            if not path.is_file() or rel.parts[0] == "Test" or path.suffix == ".md":
                continue
            if str(rel) == "LICENSE":
                continue
            if path.is_symlink() or path.suffix not in {".php", ".phtml", ".xml", ".js", ".css", ".html", ".json"}:
                raise ValueError(f"Unexpected runtime file {path}")
            expected.add(path.relative_to(ROOT).as_posix())
    return expected


def check_archive(path, expected):
    with ZipFile(path) as archive:
        files = [item.filename for item in archive.infolist() if not item.is_dir()]
        if len(files) != len(expected) or set(files) != expected:
            raise ValueError(f"{path.name} has duplicate or mismatched files: {set(files) ^ expected}")
        for name in files:
            if archive.read(name) != (ROOT / name).read_bytes():
                raise ValueError(f"{name} differs from the checkout in {path.name}")


def install(directory, archive):
    package = json.loads((ROOT / "composer.json").read_text())
    if package["name"] != NAME or package["type"] != "library" or "version" in package:
        raise ValueError("Expected one unversioned suite library")
    if package["replace"].get("samjuk/m2-meta-security-suite") != "self.version":
        raise ValueError("Missing versioned replacement of the private preview")
    for module in MODULES:
        path = ROOT / ("m2-module-security-" + module.lower()) / "composer.json"
        metadata = json.loads(path.read_text())
        if metadata["name"] != "samjuk/" + path.parent.name:
            raise ValueError(f"Wrong Magento module identity in {path}")
        if module != "Base" and "samjuk/m2-module-security-base" not in metadata["require"]:
            raise ValueError(f"Missing Base dependency in {path}")
        for dependency, constraint in metadata["require"].items():
            if dependency.startswith("magento/") and package["require"].get(dependency) != constraint:
                raise ValueError(f"Root requirement for {dependency} differs from {path}")
    package.update(version=VERSION, dist={"type": "zip", "url": archive.as_uri()})
    project = {
        "name": "test/security-install",
        "repositories": [
            {"type": "package", "package": package},
            {"type": "composer", "url": "https://mirror.mage-os.org/", "only": ["magento/*"]},
        ],
        "require": {NAME: VERSION},
    }
    (directory / "composer.json").write_text(json.dumps(project))
    run("composer", "install", "--no-interaction", "--no-scripts", "--no-plugins", "--prefer-dist",
        "--no-progress", cwd=directory)
    run("php", str(ROOT / "scripts/check-registration.php"), *MODULES, cwd=directory)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp).resolve()
        archive = directory / "git.zip"
        run("git", "archive", "--format=zip", "-o", str(archive), "HEAD")
        run("composer", "archive", "--format=zip", "--dir", str(directory), "--file=composer")
        expected = runtime_files()
        for path in (archive, directory / "composer.zip"):
            check_archive(path, expected)
        install(directory, archive)
        print(f"Both archives match all {len(expected)} runtime files. Installed {len(MODULES)} modules.")
