# Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
# SPDX-License-Identifier: OSL-3.0

"""Summarise PHPUnit line coverage for every Magento module."""

import sys
from pathlib import Path
from xml.etree import ElementTree

root = Path(__file__).resolve().parents[1]
minimum = {
    "account": 50, "audit": 30, "base": 44, "csp": 44,
    "fraud": 47, "integrity": 42, "ratelimit": 53, "webapi": 45,
}
modules = sorted(root.glob("m2-module-security-*"))
if {module.name for module in modules} != {"m2-module-security-" + name for name in minimum}:
    raise SystemExit("Update the coverage thresholds for the installed modules")
failures = []
totals = {module.name: [0, 0] for module in modules}
for file in ElementTree.parse(sys.argv[1]).iter("file"):
    path = Path(file.get("name"))
    module = next((part for part in path.parts if part in totals), None)
    if not module or "Test" in path.parts:
        raise SystemExit(f"Unexpected coverage source {path}")
    metrics = file.find("metrics")
    totals[module][0] += int(metrics.get("coveredstatements"))
    totals[module][1] += int(metrics.get("statements"))

print("| Module | Covered lines | Coverage |")
print("|---|---:|---:|")
for name, (covered, total) in totals.items():
    if not covered or not total:
        raise SystemExit(f"No production coverage for {name}")
    floor = minimum[name.removeprefix("m2-module-security-")]
    if 100 * covered < floor * total:
        failures.append(f"{name} fell below {floor}% line coverage")
    print(f"| {name} | {covered}/{total} | {covered / total:.1%} |")
covered, total = map(sum, zip(*totals.values()))
print(f"| **Suite** | {covered}/{total} | **{covered / total:.1%}** |")
if failures:
    raise SystemExit("\n".join(failures))
