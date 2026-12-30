#!/usr/bin/env python3
"""Diff the two engines. Python writes results/measurement.json; src/engine.js
recomputes the same fields from the same pinned data. If they disagree, the page
is wrong and the check says which field and both values."""
import json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def walk(a, b, path, out):
    if type(a) is not type(b) and not (isinstance(a, (int, float)) and isinstance(b, (int, float))):
        out.append((path, a, b)); return
    if isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                out.append((path + "." + k, a.get(k, "<missing>"), b.get(k, "<missing>")))
            else:
                walk(a[k], b[k], path + "." + k, out)
    elif isinstance(a, list):
        if len(a) != len(b):
            out.append((path + ".length", len(a), len(b)))
        for i, (x, y) in enumerate(zip(a, b)):
            walk(x, y, "%s[%d]" % (path, i), out)
    else:
        if a != b:
            out.append((path, a, b))

def main():
    py = json.load(open(os.path.join(ROOT, "results", "measurement.json")))
    out = subprocess.run(["node", os.path.join(ROOT, "src", "engine.js")],
                         capture_output=True, text=True)
    if out.returncode != 0:
        print("node failed:", out.stderr[:2000]); return 2
    js = json.loads(out.stdout)
    diffs = []
    for section in ("funnel", "catalog", "collection_bill", "gaps", "by_tactic", "levels"):
        walk(py.get(section), js.get(section), section, diffs)
    for field in ("aggregation_rules", "correlation_rules"):
        walk(py.get(field), js.get(field), field, diffs)
    if diffs:
        print("the two engines disagree on %d field(s):" % len(diffs))
        for p, a, b in diffs[:20]:
            print("  %s\n    python %r\n    js     %r" % (p, a, b))
        return 1
    print("the two engines agree on every published field")
    print("  rules %d, instances %d, techniques %d, log sources %d" % (
        py["funnel"]["rules_parsed"], py["funnel"]["rule_technique_instances"],
        py["funnel"]["distinct_techniques"], py["collection_bill"]["distinct_log_sources"]))
    return 0

if __name__ == "__main__":
    sys.exit(main())
