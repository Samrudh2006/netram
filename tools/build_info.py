#!/usr/bin/env python3
"""build_info.py - one request that says which build a reader is looking at.

The Pages build record names a commit, but it takes an authenticated API call to
read. This writes build.json at the site root with the commit, the tree and the
sha256 of every served file, so a reader - or a lane - can check the deployed page
with one unauthenticated request.

The one thing build.json cannot do is name the commit that contains it: a file
cannot carry its own commit's hash. It names the commit whose files it describes,
and `--check` proves that by comparing every listed hash against that commit's
blobs. build.json itself and the meta tag the page fills from it are the only
exceptions, and the file says so.

    python3 tools/build_info.py           write build.json
    python3 tools/build_info.py --check   verify the served files match the named commit
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(ROOT, "build.json")

# Every file the site serves that a reader could be looking at.
SERVED = [
    "index.html", "style.css", "app.js",
    "results/measurement.json",
    "data/attack.json", "data/sigma.json", "data/components.json",
    "FACTS.md", "README.md",
]


def git(*args):
    return subprocess.run(["git", "-C", ROOT] + list(args), capture_output=True, text=True, check=True).stdout.strip()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build():
    files = {}
    for path in SERVED:
        full = os.path.join(ROOT, path)
        if os.path.exists(full):
            files[path] = sha256_file(full)
    doc = {
        "sha": git("rev-parse", "HEAD"),
        "short": git("rev-parse", "--short", "HEAD"),
        "tree": git("rev-parse", "HEAD^{tree}"),
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "files": files,
        "note": ("The files listed here match commit <sha> byte for byte. build.json cannot name the "
                 "commit that contains it, and the page's build meta tag is filled from this file at "
                 "load, so those two are the only things outside the named commit."),
    }
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
        fh.write("\n")
    return doc


def have_commit(sha):
    try:
        git("cat-file", "-e", sha + "^{commit}")
        return True
    except subprocess.CalledProcessError:
        return False


def fetch_commit(sha):
    """CI checks out one commit, so the commit build.json names is usually absent.
    Fetch just that one so the comparison below is real rather than skipped."""
    try:
        git("fetch", "--depth", "1", "origin", sha)
        return True
    except subprocess.CalledProcessError:
        return False


def check():
    """Every listed file must match the named commit's blob, and the disk."""
    with open(OUT, encoding="utf-8") as fh:
        doc = json.load(fh)
    problems = []
    if not have_commit(doc["sha"]):
        if fetch_commit(doc["sha"]):
            print("fetched commit %s, which this clone did not hold" % doc["sha"][:7])
        else:
            print("BUILD: commit %s is not in this clone and could not be fetched, so the blobs "
                  "it names cannot be checked" % doc["sha"][:7], file=sys.stderr)
            return 1
    for path, expected in sorted(doc["files"].items()):
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            problems.append("%s is listed but not on disk" % path)
            continue
        if sha256_file(full) != expected:
            problems.append("%s does not match the hash in build.json" % path)
            continue
        try:
            committed = git("rev-parse", "%s:%s" % (doc["sha"], path))
        except subprocess.CalledProcessError:
            problems.append("%s is not in commit %s" % (path, doc["sha"][:7]))
            continue
        on_disk = git("hash-object", path)
        if committed != on_disk:
            problems.append("%s differs from commit %s" % (path, doc["sha"][:7]))
    if problems:
        for problem in problems:
            print("BUILD: " + problem, file=sys.stderr)
        return 1
    print("%d file(s) match commit %s and its blobs" % (len(doc["files"]), doc["short"]))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args(argv)
    if args.check:
        return check()
    doc = build()
    print("build.json: %s, %d files" % (doc["short"], len(doc["files"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
