#!/usr/bin/env python3
"""stamp.py - put a content hash on every asset the page loads.

GitHub Pages caches assets by URL, so after a deploy a browser can keep running
last deploy's app.js while the HTML is new. That happened on 2026-12-28: the page
served the fixed code's index.html with the old app.js from cache, and a mixed-file
test kept showing a bug that was already fixed.

Stamping every script and stylesheet with the first eight characters of its own
sha256 gives each version its own URL, so a new file is always a new fetch.

    python3 tools/stamp.py          rewrite index.html
    python3 tools/stamp.py --check  exit 1 if index.html is out of date (CI)
"""

import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGES = ["index.html"]
ASSETS = ["style.css", "app.js"]


def digest(name):
    with open(os.path.join(HERE, name), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()[:8]


def rewrite(html):
    out = html
    for name in ASSETS:
        v = digest(name)
        out = re.sub(r'(["\'])' + re.escape(name) + r'(\?v=[^"\']*)?(["\'])',
                     lambda m: f"{m.group(1)}{name}?v={v}{m.group(3)}", out)
    return out


def main():
    check = "--check" in sys.argv
    stale = []
    for page in PAGES:
        path = os.path.join(HERE, page)
        with open(path, encoding="utf-8") as fh:
            html = fh.read()
        stamped = rewrite(html)
        if html == stamped:
            continue
        if check:
            stale.append(page)
        else:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(stamped)
            print(f"stamped {page}")
    if check:
        if stale:
            print("out of date: " + ", ".join(stale) + "; run python3 tools/stamp.py", file=sys.stderr)
            return 1
        print("asset stamps are current")
    return 0


if __name__ == "__main__":
    sys.exit(main())
