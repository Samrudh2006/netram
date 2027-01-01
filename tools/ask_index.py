#!/usr/bin/env python3
"""ask_index.py - the answer the page and the command line both read.

netram measures a library against MITRE's own detection model. This turns that
measurement into something a visitor can ask a question of: given a technique, or
given a rule, does the current model support it, what log sources does it name, and
how many of the corpus's rules for it carry a logsource family the model never names?

The answer is written here once, from data/attack.json and data/sigma.json, and read
by two readers that must not disagree: the page fetches a shard, `netram.py` reads the
same shard from disk. A reader that recomputed the joins for itself would be a third
engine; tools/ask_check.py recomputes them straight from the two data files and fails
when the index and the data part company.

The joins are measure.py's, deliberately the same ones: PRODUCT_PLATFORMS maps a Sigma
product to the ATT&CK platforms it can cover, and a rule is a family miss when its
product's log source family never appears in the log sources MITRE attaches to the
technique it is tagged with. Anything else would be a second opinion about what a miss
is.

    python3 tools/ask_index.py           write data/ask/
    python3 tools/ask_index.py --check   exit 1 if data/ask/ is not what this would write
"""
import collections
import hashlib
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTACK = os.path.join(ROOT, "data", "attack.json")
SIGMA = os.path.join(ROOT, "data", "sigma.json")
OUT = os.path.join(ROOT, "data", "ask")

# The same table measure.py carries: a Sigma product -> the ATT&CK platforms its
# telemetry can cover. A product absent here is unmapped rather than guessed at.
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

# The same family map measure.py carries for the family-miss join.
FAMILY_OF_PRODUCT = {
    "windows": "WinEventLog", "linux": "linux", "macos": "macOS", "aws": "AWS",
    "azure": "Azure", "gcp": "GCP", "m365": "M365", "okta": "Okta", "zeek": "zeek",
    "kubernetes": "Kubernetes",
}


def shard_of(technique):
    return technique[:4] if len(technique) >= 4 and technique[0] == "T" else "_"


def family_miss(rule, tech):
    """The rule's own logsource family never appears in the log sources MITRE names for
    the technique. Same rule as measure.py, so the page and the FACTS table agree."""
    fam = FAMILY_OF_PRODUCT.get((rule.get("product") or "").lower())
    if not fam:
        return False
    sources = tech.get("log_sources") or []
    if not sources:
        return False
    return not any(s.startswith(fam) for s in sources)


def platform_match(rule, tech):
    """Does the rule's platform appear among the platforms MITRE's analytics name?"""
    platforms = PRODUCT_PLATFORMS.get((rule.get("product") or "").lower()) or []
    if not platforms:
        return None                       # unmapped product: counted, not guessed at
    named = tech.get("analytic_platforms") or []
    return bool(set(platforms) & set(named))


def build():
    attack = json.load(open(ATTACK, encoding="utf-8"))
    sigma = json.load(open(SIGMA, encoding="utf-8"))
    tech = attack["techniques"]
    rules = sigma["rules"]

    by_technique = collections.defaultdict(list)
    for r in rules:
        for t in r["techniques"]:
            if t in tech:
                by_technique[t].append(r)

    techniques = {}
    for t, members in by_technique.items():
        v = tech[t]
        rows = []
        for r in sorted(members, key=lambda r: (r["path"])):
            rows.append([
                r["path"], r["title"], r.get("product"), r.get("category"),
                r.get("level"), 1 if family_miss(r, v) else 0,
                platform_match(r, v),
            ])
        techniques[t] = {
            "name": v.get("name"), "tactic": v.get("tactic"),
            "strategies": len(v.get("strategies") or []),
            "components": len(v.get("components") or []),
            "platforms": v.get("analytic_platforms") or [],
            "log_sources": v.get("log_sources") or [],
            "deprecated": bool(v.get("deprecated")), "revoked": bool(v.get("revoked")),
            "rules": rows,
        }

    silent = sorted(t for t, v in tech.items() if not (v.get("strategies") or []))
    totals = {
        "techniques_in_model": len(tech),
        "techniques_with_strategy": sum(1 for v in tech.values() if v.get("strategies")),
        "techniques_without_strategy": len(silent),
        "techniques_tagged_by_corpus": len(by_technique),
        "rules": len(rules),
        "rules_tagged": sum(1 for r in rules if r["techniques"]),
        "instances": sum(len(r["techniques"]) for r in rules if r["techniques"]),
        "family_miss_instances": sum(1 for v in techniques.values() for row in v["rules"] if row[5]),
        "platform_matched": sum(1 for v in techniques.values() for row in v["rules"] if row[6] is True),
        # Rules, not instances: a rule tagged with two techniques and no platform mapping is one
        # rule the platform hop cannot decide, which is how the published funnel counts it.
        "unmapped_rules": len({row[0] for v in techniques.values() for row in v["rules"] if row[6] is None}),
    }

    corpus = {
        "attack_file": "data/attack.json",
        "attack_sha256": hashlib.sha256(open(ATTACK, "rb").read()).hexdigest(),
        "sigma_file": "data/sigma.json",
        "sigma_sha256": hashlib.sha256(open(SIGMA, "rb").read()).hexdigest(),
        "attack": attack["source"],
        "sigma": {k: sigma["source"][k] for k in ("commit", "commit_date", "rule_files", "manifest_sha256")
                  if k in sigma["source"]},
    }

    meta = {
        "corpus": corpus,
        "totals": totals,
        # Every technique the model carries, tagged by the corpus or not, so a question about
        # one the corpus never tags still gets the model's own answer instead of "no rule".
        "model": {t: {"name": v.get("name"), "strategies": len(v.get("strategies") or []),
                      "components": len(v.get("components") or []),
                      "platforms": v.get("analytic_platforms") or [],
                      "log_sources": len(v.get("log_sources") or [])}
                  for t, v in sorted(tech.items())},
        "techniques": {
            t: {"rules": len(v["rules"]),
                "strategies": v["strategies"], "components": v["components"],
                "shard": shard_of(t)}
            for t, v in sorted(techniques.items())
        },
    }

    shards = collections.defaultdict(dict)
    for t, v in sorted(techniques.items()):
        shards[shard_of(t)][t] = v

    files = {"techniques.json": json.dumps(meta, indent=1, sort_keys=True) + "\n"}
    for shard, techs in sorted(shards.items()):
        files[shard + ".json"] = json.dumps({"shard": shard, "techniques": techs},
                                            indent=1, sort_keys=True) + "\n"
    return files


def main(argv):
    check = "--check" in argv
    files = build()
    os.makedirs(OUT, exist_ok=True)
    existing = sorted(f for f in os.listdir(OUT) if f.endswith(".json")) if os.path.isdir(OUT) else []
    stale = []
    for name, body in sorted(files.items()):
        path = os.path.join(OUT, name)
        have = open(path, encoding="utf-8").read() if os.path.exists(path) else None
        if have != body:
            stale.append(name)
            if not check:
                open(path, "w", encoding="utf-8").write(body)
    extra = [f for f in existing if f not in files]
    if extra:
        stale.extend(extra)
        if not check:
            for f in extra:
                os.remove(os.path.join(OUT, f))
    t = json.loads(files["techniques.json"])["totals"]
    if check:
        if stale:
            print("data/ask is out of date: %s; run python3 tools/ask_index.py" % ", ".join(stale),
                  file=sys.stderr)
            return 1
        print("the ask index is current: %d techniques, %d rule-technique instances, %d shards"
              % (t["techniques_tagged_by_corpus"], t["instances"], len(files) - 1))
        return 0
    print("ask index: %d techniques the corpus tags, %d instances, %d family misses, %d shards"
          % (t["techniques_tagged_by_corpus"], t["instances"], t["family_miss_instances"],
             len(files) - 1))
    for name in sorted(files):
        print("  data/ask/%-16s %7d bytes" % (name, len(files[name])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
