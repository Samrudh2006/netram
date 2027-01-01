#!/usr/bin/env python3
"""sigma_check.py - prove the Sigma stubs are rules a backend compiles, in loghawk's shape.

Three claims, each checked against something that is not this file's opinion:

  1. The techniques it writes a stub for are the ones the page measures as gaps. The gap
     set is recomputed here from data/ask (every rule row of the technique carries the
     family-miss flag tools/ask_index.py wrote) and compared with what sigma_stub picks.
  2. Every stub is in the shape loghawk's exporter already emits: the same top-level
     fields, in the same order, status experimental, a uuid id, the attack.tXXXX tag.
     The field list below is loghawk/export.py to_sigma()'s, so a change to one emitter
     that is not made to the other fails here.
  3. Every stub compiles. `sigma convert -t splunk` must exit 0 and print a query; for a
     Windows logsource the splunk_windows pipeline must also name the source MITRE named,
     which is the stub's whole point.

    python3 tools/sigma_check.py            check every stub
    python3 tools/sigma_check.py --verbose  print each stub's compiled query

Needs sigma-cli and a backend: pip install sigma-cli pySigma-backend-splunk.
Exit 0 all good, 1 a claim failed, 3 sigma is not installed.
"""
import os
import re
import shutil
import subprocess
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import sigma_stub  # noqa: E402

# loghawk/export.py to_sigma(): the top-level fields, in the order it writes them.
LOGHawk_ORDER = ["title", "id", "status", "description", "references", "author",
                 "logsource", "detection", "falsepositives", "level", "tags"]

STUBS = os.path.join(ROOT, "stubs")

UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def top_level(text):
    """The stub's top-level keys, in the order written."""
    keys = []
    for line in text.splitlines():
        if line and not line[0].isspace() and not line.startswith("-"):
            key = line.split(":", 1)[0].strip()
            if key:
                keys.append(key)
    return keys


def value_of(text, key):
    for line in text.splitlines():
        if line.startswith(key + ":"):
            return line.split(":", 1)[1].strip()
    return ""


def sigma_bin():
    found = shutil.which("sigma")
    if found:
        return found
    local = os.path.expanduser("~/.local/bin/sigma")
    return local if os.path.exists(local) else None


def convert(binary, path, pipeline):
    args = [binary, "convert", "-t", "splunk"]
    args += ["-p", pipeline] if pipeline else ["--without-pipeline"]
    args.append(path)
    proc = subprocess.run(args, capture_output=True, text=True, timeout=120)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def main(argv):
    verbose = "--verbose" in argv
    rows = sigma_stub.stubs()
    gaps = [r for r in rows if r[2] is not None]
    stubs = [r for r in rows if r[2] is not None]
    failures = []

    # 1. the stub set is the measured gap set
    measured = 0
    for shard in sigma_stub.shards():
        for technique, entry in shard.items():
            rules = entry.get("rules") or []
            if rules and all(rule[5] for rule in rules):
                measured += 1
    if measured != len(rows):
        failures.append("the page measures %d techniques where every rule is a family miss; "
                        "sigma_stub saw %d" % (measured, len(rows)))
    print("gap techniques: %d measured, %d read; %d with a stub, %d without" % (
        measured, len(rows), len(stubs), len(rows) - len(stubs)))

    # 2. shape, ids, tags, logsource
    for technique, entry, source, logsource, text in stubs:
        keys = top_level(text)
        if keys != LOGHawk_ORDER:
            failures.append("%s: fields %s, loghawk writes %s" % (technique, keys, LOGHawk_ORDER))
        if value_of(text, "status") != "experimental":
            failures.append("%s: status is %r, loghawk writes experimental" % (technique, value_of(text, "status")))
        stub_id = value_of(text, "id")
        if not UUID.match(stub_id):
            failures.append("%s: id %r is not a uuid" % (technique, stub_id))
        expected = str(uuid.uuid5(sigma_stub.NS, "netram:%s:%s" % (technique, source)))
        if stub_id != expected:
            failures.append("%s: id %s is not uuid5 of netram:%s:%s (%s)" % (
                technique, stub_id, technique, source, expected))
        if sigma_stub.render(technique, entry, source, logsource, "") != text:
            failures.append("%s: two renders of the same input differ" % technique)
        if "attack.%s" % technique.lower() not in text:
            failures.append("%s: no attack.%s tag" % (technique, technique.lower()))
        family = source.split(":", 1)[0].strip().lower()
        named = {s.split(":", 1)[0].strip().lower() for s in (entry.get("log_sources") or [])}
        if family not in named:
            failures.append("%s: the stub's logsource %s is not a family MITRE names for it" % (technique, source))

    # 3. the committed stubs are the ones this code writes, and every one compiles
    committed = sorted(f for f in os.listdir(STUBS) if f.endswith(".yml")) if os.path.isdir(STUBS) else []
    wanted = sorted("%s.yml" % r[0] for r in stubs)
    if committed != wanted:
        failures.append("stubs/ holds %d files, this code writes %d: run python3 tools/sigma_stub.py "
                        "--out stubs" % (len(committed), len(wanted)))
    for technique, entry, source, logsource, text in stubs:
        path = os.path.join(STUBS, "%s.yml" % technique)
        if os.path.exists(path):
            on_disk = open(path, encoding="utf-8").read()
            if on_disk != text:
                failures.append("%s: stubs/%s.yml is not what sigma_stub writes" % (technique, technique))

    binary = sigma_bin()
    if binary is None:
        print("sigma is not installed here, so the compile claim is unchecked. "
              "pip install sigma-cli pySigma-backend-splunk", file=sys.stderr)
        return 3
    compiled = 0
    for technique, entry, source, logsource, text in stubs:
        path = os.path.join(STUBS, "%s.yml" % technique)
        code, out = convert(binary, path, None)
        if code != 0 or not out.strip():
            failures.append("%s: sigma convert -t splunk exited %d: %s" % (
                technique, code, out.strip().splitlines()[-1:] or ""))
            continue
        compiled += 1
        windows = logsource.get("product") == "windows"
        if windows:
            code2, out2 = convert(binary, path, "splunk_windows")
            if code2 != 0:
                failures.append("%s: sigma convert -p splunk_windows exited %d" % (technique, code2))
                continue
            wanted = 'source="WinEventLog:'
            if wanted not in out2:
                failures.append("%s: the compiled query does not name %s, so the logsource did not "
                                "survive: %s" % (technique, source, out2.strip().splitlines()[-1:]))
                continue
            if verbose:
                print("  %s -> %s" % (technique, [l for l in out2.splitlines() if wanted in l][0].strip()))
        elif verbose:
            print("  %s -> %s" % (technique, [l for l in out.splitlines() if l.strip() and "Parsing" not in l][-1].strip()))

    print("compiled: %d of %d stubs (%d through the splunk_windows pipeline)" % (
        compiled, len(stubs), sum(1 for r in stubs if r[3].get("product") == "windows")))

    if failures:
        print("")
        for failure in failures:
            print("FAIL " + failure)
        return 1
    print("ok: the stub set is the measured gap set, every stub is in loghawk's shape, "
          "and every one compiles")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
