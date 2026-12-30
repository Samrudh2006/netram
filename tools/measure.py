#!/usr/bin/env python3
"""Every number the page prints, computed in Python, written to results/measurement.json.

src/engine.js computes the same numbers in the browser from the same two files.
tools/engine_check.py diffs the two. If they disagree the page is wrong.
"""
import json, os, hashlib, collections

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Sigma logsource product -> the ATT&CK platforms that product's telemetry can
# actually cover. Every value is a platform name MITRE itself uses. A product
# that is not in this table is counted as unmapped and excluded from the
# platform hop rather than guessed at.
PRODUCT_PLATFORMS = {
    "windows": ["Windows"],
    "linux": ["Linux"],
    "macos": ["macOS"],
    "azure": ["IaaS", "Identity Provider", "Office Suite", "SaaS", "Office 365"],
    "aws": ["IaaS", "Identity Provider"],
    "gcp": ["IaaS", "Identity Provider"],
    "m365": ["Office Suite", "Office 365", "Identity Provider", "SaaS"],
    "okta": ["Identity Provider"],
    "onelogin": ["Identity Provider"],
    "zeek": ["Network Devices"],
    "cisco": ["Network Devices"],
    "fortigate": ["Network Devices"],
    "huawei": ["Network Devices"],
    "juniper": ["Network Devices"],
    "rpc_firewall": ["Network Devices"],
    "kubernetes": ["Containers"],
    "github": ["SaaS"],
    "bitbucket": ["SaaS"],
}

def load():
    attack = json.load(open(os.path.join(ROOT, "data", "attack.json")))
    sigma = json.load(open(os.path.join(ROOT, "data", "sigma.json")))
    return attack, sigma

def rule_platforms(rule):
    p = (rule.get("product") or "").lower()
    return PRODUCT_PLATFORMS.get(p, [])

def measure():
    attack, sigma = load()
    tech = attack["techniques"]
    rules = sigma["rules"]
    tagged = [r for r in rules if r["techniques"]]
    instances = [(r, t) for r in tagged for t in r["techniques"]]

    all_tech = len(tech)
    no_strategy = sorted([t for t, v in tech.items() if not v["strategies"]])
    no_component = sorted([t for t, v in tech.items() if not v["components"]])

    distinct_tagged = sorted({t for _, t in instances})
    tagged_no_strategy = [t for t in distinct_tagged if not tech[t]["strategies"]]
    tagged_no_component = [t for t in distinct_tagged if not tech[t]["components"]]

    mapped = [(r, t) for r, t in instances if rule_platforms(r)]
    unmapped_rules = [r for r in tagged if not rule_platforms(r)]
    platform_match = [(r, t) for r, t in mapped
                      if set(rule_platforms(r)) & set(tech[t]["analytic_platforms"])]

    # the collection bill: every log source name MITRE attaches to an analytic
    # for a technique this library claims to detect
    bill = collections.Counter()
    for t in distinct_tagged:
        for ls in tech[t]["log_sources"]:
            bill[ls] += 1
    families = collections.Counter(ls.split(":")[0] for ls in bill)

    # per-tactic view of the 211
    tactic = collections.defaultdict(lambda: {"techniques": 0, "no_strategy": 0})
    for t, v in tech.items():
        k = v.get("tactic") or "unassigned"
        tactic[k]["techniques"] += 1
        if not v["strategies"]:
            tactic[k]["no_strategy"] += 1

    # rules whose own logsource family has no counterpart in the log source
    # names MITRE attaches to the techniques it tags
    fam_of_product = {
        "windows": "WinEventLog", "linux": "linux", "macos": "macOS",
        "aws": "AWS", "azure": "Azure", "gcp": "GCP", "m365": "M365",
        "okta": "Okta", "zeek": "zeek", "kubernetes": "Kubernetes",
    }
    family_miss = [(r, t) for r, t in mapped
                   if fam_of_product.get((r.get("product") or "").lower())
                   and tech[t]["log_sources"]
                   and not any(ls.startswith(fam_of_product[(r["product"] or "").lower()])
                               for ls in tech[t]["log_sources"])]

    level = collections.Counter(r["level"] or "unset" for r in tagged)
    agg = sum(1 for r in rules if r["has_aggregation"])
    corr = sum(1 for r in rules if r["has_correlation"])

    out = {
        "sources": {
            "attack": attack["source"],
            "sigma": sigma["source"],
            "sigma_rules_skipped": len(sigma["skipped"]),
        },
        "funnel": {
            "rules_parsed": len(rules),
            "rules_tagged": len(tagged),
            "rule_technique_instances": len(instances),
            "distinct_techniques": len(distinct_tagged),
            "instances_with_strategy": sum(1 for _, t in instances if tech[t]["strategies"]),
            "instances_with_log_source": sum(1 for _, t in instances if tech[t]["components"]),
            "instances_mapped_logsource": len(mapped),
            "instances_platform_match": len(platform_match),
            "rules_unmapped_logsource": len(unmapped_rules),
            "instances_family_miss": len(family_miss),
        },
        "catalog": {
            "techniques": all_tech,
            "with_strategy": sum(1 for v in tech.values() if v["strategies"]),
            "without_strategy": len(no_strategy),
            "without_component": len(no_component),
            "tagged_without_strategy": len(tagged_no_strategy),
            "tagged_without_component": len(tagged_no_component),
            "strategies": attack["source"]["strategies"],
            "analytics": attack["source"]["analytics"],
            "components": attack["source"]["components"],
            "techniques_carrying_retired_field": attack["source"]["techniques_with_retired_field"],
        },
        "collection_bill": {
            "distinct_log_sources": len(bill),
            "families": dict(sorted(families.items(), key=lambda kv: (-kv[1], kv[0]))),
            "top": [{"log_source": k, "techniques": v} for k, v in bill.most_common(12)],
        },
        "gaps": {
            "without_strategy": no_strategy,
            "tagged_without_component": tagged_no_component,
            "family_miss_examples": [
                {"rule": r["title"], "path": r["path"], "product": r["product"],
                 "technique": t, "log_sources": tech[t]["log_sources"][:6]}
                for r, t in family_miss[:10]],
        },
        "by_tactic": {k: v for k, v in sorted(tactic.items())},
        "levels": dict(level),
        "aggregation_rules": agg,
        "correlation_rules": corr,
    }
    return out

def main():
    res = measure()
    res["measurement"] = {"generated": None}
    path = os.path.join(ROOT, "results", "measurement.json")
    body = json.dumps(res, indent=1, sort_keys=True)
    res["report_sha256"] = hashlib.sha256(body.encode()).hexdigest()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w").write(json.dumps(res, indent=1, sort_keys=True))
    f = res["funnel"]
    print("funnel", json.dumps(f))
    print("catalog", json.dumps(res["catalog"]))
    print("bill", res["collection_bill"]["distinct_log_sources"], "log sources;",
          len(res["collection_bill"]["families"]), "families")
    print("top", [x["log_source"] for x in res["collection_bill"]["top"][:5]])
    print("levels", res["levels"], "agg", res["aggregation_rules"], "corr", res["correlation_rules"])
    print("tagged_without_component", res["catalog"]["tagged_without_component"],
          res["gaps"]["tagged_without_component"])

if __name__ == "__main__":
    main()
