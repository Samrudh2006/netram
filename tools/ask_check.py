#!/usr/bin/env python3
"""ask_check.py - the index, the page and the command line must agree with the data.

Three readers of one measurement can drift three ways, so this checks all three against
the thing they are about - data/attack.json and data/sigma.json - and against the
published results/measurement.json, never against each other:

  1. the index is the data. Every technique, every rule row, every family-miss and
     platform flag is recomputed here with its own joins and compared to data/ask/.
  2. the index totals are the published measurement. The funnel and catalog numbers on
     the page and in FACTS.md come from results/measurement.json; the tool must not
     answer with a number those do not publish.
  3. the command line answers what the index says, including the three edge cases: a
     technique the model has and the corpus does not tag, a technique that does not
     exist, and a rule with no technique tag.

    python3 tools/ask_check.py

Exit 0 clean, 1 a disagreement (with the first few named), 3 nothing to check.
"""
import collections
import hashlib
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INDEX = os.path.join(ROOT, "data", "ask")
ATTACK = os.path.join(ROOT, "data", "attack.json")
SIGMA = os.path.join(ROOT, "data", "sigma.json")
MEASUREMENT = os.path.join(ROOT, "results", "measurement.json")
CLI = os.path.join(ROOT, "netram.py")

PRODUCT_PLATFORMS = {
    "windows": ["Windows"], "linux": ["Linux"], "macos": ["macOS"],
    "azure": ["IaaS", "Identity Provider", "Office Suite", "SaaS", "Office 365"],
    "aws": ["IaaS", "Identity Provider"], "gcp": ["IaaS", "Identity Provider"],
    "m365": ["Office Suite", "Office 365", "Identity Provider", "SaaS"],
    "okta": ["Identity Provider"], "onelogin": ["Identity Provider"],
    "zeek": ["Network Devices"], "cisco": ["Network Devices"],
    "fortigate": ["Network Devices"], "huawei": ["Network Devices"],
    "juniper": ["Network Devices"], "rpc_firewall": ["Network Devices"],
    "kubernetes": ["Containers"], "github": ["SaaS"], "bitbucket": ["SaaS"],
}
FAMILY_OF_PRODUCT = {
    "windows": "WinEventLog", "linux": "linux", "macos": "macOS", "aws": "AWS",
    "azure": "Azure", "gcp": "GCP", "m365": "M365", "okta": "Okta", "zeek": "zeek",
    "kubernetes": "Kubernetes",
}
problems = []


def bad(msg):
    problems.append(msg)


def shard_of(t):
    return t[:4] if len(t) >= 4 and t[0] == "T" else "_"


def check_index():
    attack = json.load(open(ATTACK, encoding="utf-8"))
    sigma = json.load(open(SIGMA, encoding="utf-8"))
    meta = json.load(open(os.path.join(INDEX, "techniques.json"), encoding="utf-8"))
    tech = attack["techniques"]
    rules = sigma["rules"]

    if meta["corpus"]["attack_sha256"] != hashlib.sha256(open(ATTACK, "rb").read()).hexdigest():
        bad("the index was built from a different data/attack.json than the one here")
    if meta["corpus"]["sigma_sha256"] != hashlib.sha256(open(SIGMA, "rb").read()).hexdigest():
        bad("the index was built from a different data/sigma.json than the one here")
    if len(meta["model"]) != len(tech):
        bad("the index's model block holds %d techniques, the bundle has %d"
            % (len(meta["model"]), len(tech)))

    want = collections.defaultdict(list)
    for r in rules:
        for t in r["techniques"]:
            if t in tech:
                want[t].append(r)
    if set(want) != set(meta["techniques"]):
        bad("the tagged technique list differs from the data (%d in the index, %d in the data)"
            % (len(meta["techniques"]), len(want)))

    shards = {}
    checked = 0
    for t, entry in meta["techniques"].items():
        shard = entry["shard"]
        if shard not in shards:
            path = os.path.join(INDEX, shard + ".json")
            if not os.path.exists(path):
                bad("the meta names shard %s but data/ask/%s.json does not exist" % (shard, shard))
                shards[shard] = {}
                continue
            shards[shard] = json.load(open(path, encoding="utf-8"))["techniques"]
        got = shards[shard].get(t)
        if got is None:
            bad("%s is listed in the meta but missing from shard %s" % (t, shard))
            continue
        members = want[t]
        if len(got["rules"]) != len(members):
            bad("%s: index has %d rules, the data has %d" % (t, len(got["rules"]), len(members)))
        v = tech[t]
        if got["strategies"] != len(v.get("strategies") or []):
            bad("%s: index says %d strategies, the bundle has %d"
                % (t, got["strategies"], len(v.get("strategies") or [])))
        if sorted(got["log_sources"]) != sorted(v.get("log_sources") or []):
            bad("%s: the index's log source list differs from the bundle's" % t)
        by_path = {r["path"]: r for r in members}
        for row in got["rules"]:
            src = by_path.get(row[0])
            if src is None:
                bad("%s: the index carries %s, which the data does not tag with it" % (t, row[0]))
                continue
            fam = FAMILY_OF_PRODUCT.get((src.get("product") or "").lower())
            sources = v.get("log_sources") or []
            miss = bool(fam and sources and not any(s.startswith(fam) for s in sources))
            if bool(row[5]) != miss:
                bad("%s %s: index says family-miss=%s, the join says %s" % (t, row[0], row[5], miss))
            platforms = PRODUCT_PLATFORMS.get((src.get("product") or "").lower()) or []
            match = None if not platforms else bool(set(platforms) & set(v.get("analytic_platforms") or []))
            if row[6] != match:
                bad("%s %s: index says platform=%r, the join says %r" % (t, row[0], row[6], match))
            if row[1] != src["title"] or row[4] != src.get("level"):
                bad("%s %s: wrong title or level in the index" % (t, row[0]))
            checked += 1
    return checked


def check_measurement():
    meta = json.load(open(os.path.join(INDEX, "techniques.json"), encoding="utf-8"))
    m = json.load(open(MEASUREMENT, encoding="utf-8"))
    t, f, c = meta["totals"], m["funnel"], m["catalog"]
    pairs = [
        ("techniques_in_model", t["techniques_in_model"], c["techniques"]),
        ("techniques_with_strategy", t["techniques_with_strategy"], c["with_strategy"]),
        ("techniques_tagged_by_corpus", t["techniques_tagged_by_corpus"], f["distinct_techniques"]),
        ("rules", t["rules"], f["rules_parsed"]),
        ("rules_tagged", t["rules_tagged"], f["rules_tagged"]),
        ("instances", t["instances"], f["rule_technique_instances"]),
        ("family_miss_instances", t["family_miss_instances"], f["instances_family_miss"]),
        ("platform_matched", t["platform_matched"], f["instances_platform_match"]),
        ("unmapped_rules", t["unmapped_rules"], f["rules_unmapped_logsource"]),
    ]
    for name, mine, published in pairs:
        if mine != published:
            bad("the index says %s is %r, the measurement publishes %r" % (name, mine, published))
    silent = m["catalog"]["techniques"] - m["catalog"]["with_strategy"]
    if t["techniques_without_strategy"] != silent:
        bad("the index says %d techniques have no strategy, the measurement says %d"
            % (t["techniques_without_strategy"], silent))


def cli(args, stdin=None):
    return subprocess.run([sys.executable, CLI] + args, capture_output=True, text=True,
                          input=stdin, cwd=ROOT)


def check_cli():
    run = cli(["T1059.001", "--json"])
    if run.returncode != 0:
        bad("netram.py T1059.001 --json exited %d: %s" % (run.returncode, run.stderr[:200]))
    else:
        ans = json.loads(run.stdout)
        if len(ans["model"]["rules"]) != 182:
            bad("the command line gives %d rules for T1059.001, the data has 182"
                % len(ans["model"]["rules"]))
        if ans["model"]["strategies"] != 1:
            bad("the command line says T1059.001 has %d strategies, the bundle has 1"
                % ans["model"]["strategies"])

    run = cli(["T1059.001"])
    if "MITRE's model" not in run.stdout or "182 rules" not in run.stdout:
        bad("the text answer for T1059.001 does not name the model and the count: %s" % run.stdout[:200])
    for token in ("undefined", "NaN", "[object Object]"):
        if token in run.stdout:
            bad("the text answer renders %s" % token)

    # a technique the model carries and the corpus never tags: the model's own answer
    run = cli(["T1001"])
    if run.returncode != 0 or "the corpus carries no rule tagged" not in run.stdout:
        bad("an untagged technique was not answered (exit %d): %s" % (run.returncode, run.stdout[:200]))
    elif "model does carry" not in run.stdout and "model carries no detection strategy" not in run.stdout:
        bad("an untagged technique did not get the model's own answer: %s" % run.stdout[:200])

    # a technique that is not in the bundle at all
    run = cli(["T9999"])
    if run.returncode != 0 or "no rule tagged with this technique" not in run.stdout:
        bad("an unknown technique was not answered honestly (exit %d)" % run.returncode)

    # a rule whose logsource family MITRE never names: the tool's whole claim
    rule = ("title: DCE RPC MITRE BZAR\nlevel: high\ntags:\n    - attack.t1053.002\n"
            "logsource:\n    product: zeek\n    category: dce_rpc\n")
    run = cli(["-"], stdin=rule)
    if run.returncode != 0 or "appears in none of the" not in run.stdout:
        bad("a family-miss rule did not get the family-miss verdict: %s" % (run.stdout or run.stderr)[:250])

    # a rule with no technique tag
    rule = "title: Untagged\nlevel: low\nlogsource:\n    product: windows\n    category: process_creation\n"
    run = cli(["-"], stdin=rule)
    if run.returncode != 0 or "no attack.tXXXX tag" not in run.stdout:
        bad("a rule with no technique tag was not answered honestly (exit %d)" % run.returncode)

    # free text is a usage error that says what to type
    run = cli(["banana"])
    if run.returncode != 2 or "not a technique id" not in run.stderr:
        bad("free text exited %d, not a usage error naming what to type" % run.returncode)


def check_page():
    app = open(os.path.join(ROOT, "app.js"), encoding="utf-8").read()
    page = open(os.path.join(ROOT, "index.html"), encoding="utf-8").read()
    if "data/ask/" not in app:
        bad("app.js does not point at data/ask/, so the page cannot read what the command line reads")
    if 'id="now"' not in page:
        bad("index.html has no Use now section")
    if "AbortController" not in app:
        bad("app.js has no timeout on the index fetch, so a blocked network would hang the box")
    if "build.json" not in app and "build-line" not in page:
        bad("the page cannot say which build it is")


def main():
    for path in (INDEX, ATTACK, SIGMA, MEASUREMENT, CLI):
        if not os.path.exists(path):
            print("NOTHING TO CHECK: %s is missing" % os.path.relpath(path, ROOT), file=sys.stderr)
            return 3
    rows = check_index()
    check_measurement()
    check_cli()
    check_page()
    if problems:
        print("the index, the command line and the data disagree on %d point(s):" % len(problems))
        for p in problems[:12]:
            print("  " + p)
        return 1
    print("the index, the command line and the data agree: %d rule rows across the shards, "
          "and every total matches the published measurement" % rows)
    print("  the command line answers a technique, an untagged technique, an unknown technique, "
          "a family-miss rule, a rule with no tag and free text without a traceback")
    print("  the page reads the same shards, times out instead of hanging, and names its build")
    return 0


if __name__ == "__main__":
    sys.exit(main())
