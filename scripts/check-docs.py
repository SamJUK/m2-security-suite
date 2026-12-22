# Copyright (c) 2026 Sam James. Licensed under the Open Software License version 3.0.
# SPDX-License-Identifier: OSL-3.0

"""Check relative links and heading references in the maintained guides."""

import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

root = Path(__file__).resolve().parents[1]
guides = [root / name for name in ("README.md", "CONTRIBUTING.md", "USAGE.md", "UPGRADING.md",
                                   "SECURITY.md", "CHANGELOG.md", "scripts/README.md", "docs/data-handling.md")]
for module in root.glob("m2-module-security-*"):
    guides.extend([module / "README.md", module / "USAGE.md"])

links = 0
for guide in guides:
    for link in re.findall(r"\]\(([^)]+)\)", guide.read_text()):
        url = urlsplit(link)
        if url.scheme:
            continue
        target = (guide.parent / unquote(url.path)).resolve() if url.path else guide
        if not target.is_relative_to(root) or not target.is_file():
            raise SystemExit(f"{guide}: missing file {link}")
        if url.fragment:
            headings = re.findall(r"^#+ (.+)$", target.read_text(), re.MULTILINE)
            anchors = [re.sub(r"[^\w -]", "", name.lower()).replace(" ", "-") for name in headings]
            if unquote(url.fragment) not in anchors:
                raise SystemExit(f"{guide}: missing heading {link}")
        links += 1
print(f"Checked {links} local links across {len(guides)} guides")
