#!/usr/bin/env python3
"""Turn the two published sources into the compact files the page reads.

Inputs (downloaded once, outside the repo):
  enterprise-attack.json  the official ATT&CK enterprise STIX bundle
  sigma/                  a clone of SigmaHQ/sigma

Every number on the page is computed from data/attack.json + data/sigma.json by
src/engine.js, and by this file's sibling tools/measure.py in Python. The two
must agree; tools/engine_check.py diffs them.
"""
import json, glob, hashlib, os, re, subprocess, sys, collections
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTACK = os.environ.get("ATTACK_JSON", "/tmp/dl/enterprise-attack.json")
SIGMA = os.environ.get("SIGMA_DIR", "/tmp/dl/sigma")

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def attack():
    raw = open(ATTACK, "rb").read()
    bundle = json.loads(raw)
    objs = bundle["objects"]
    byid = {o["id"]: o for o in objs}
    tech = {}
    for o in objs:
        if o["type"] != "attack-pattern":
            continue
        ext = [e["external_id"] for e in o.get("external_references", [])
               if e.get("source_name") == "mitre-attack"]
        if not ext:
            continue
        tech[ext[0]] = {
            "id": ext[0], "stix": o["id"], "name": o["name"],
            "deprecated": bool(o.get("x_mitre_deprecated")),
            "revoked": bool(o.get("revoked")),
            "platforms": sorted(o.get("x_mitre_platforms") or []),
            "tactic": None,
            "strategies": [], "analytic_platforms": [], "components": [],
            "log_sources": [],
        }
    stix_to_tech = {v["stix"]: k for k, v in tech.items()}
    # tactic, for the page's grouping: kill_chain_phases
    for o in objs:
        if o["type"] != "attack-pattern":
            continue
        ext = [e["external_id"] for e in o.get("external_references", [])
               if e.get("source_name") == "mitre-attack"]
        if not ext or ext[0] not in tech:
            continue
        for ph in o.get("kill_chain_phases") or []:
            if ph.get("kill_chain_name") == "mitre-attack":
                tech[ext[0]]["tactic"] = ph.get("phase_name")
    rel = [o for o in objs if o["type"] == "relationship"]
    for r in rel:
        if r["relationship_type"] != "detects":
            continue
        s, t = byid.get(r["source_ref"]), byid.get(r["target_ref"])
        if not (s and t):
            continue
        if s["type"] != "x-mitre-detection-strategy" or t["id"] not in stix_to_tech:
            continue
        tid = stix_to_tech[t["id"]]
        det_id = [e["external_id"] for e in s.get("external_references", [])
                  if e.get("source_name") == "mitre-attack"]
        tech[tid]["strategies"].append(det_id[0] if det_id else s["id"])
        for aref in s.get("x_mitre_analytic_refs", []):
            an = byid.get(aref)
            if not an:
                continue
            for p in an.get("x_mitre_platforms") or []:
                if p not in tech[tid]["analytic_platforms"]:
                    tech[tid]["analytic_platforms"].append(p)
            for ref in an.get("x_mitre_log_source_references", []):
                dc = ref.get("x_mitre_data_component_ref")
                if dc and dc not in tech[tid]["components"]:
                    tech[tid]["components"].append(dc)
                co = byid.get(dc) if dc else None
                for ls in (co or {}).get("x_mitre_log_sources", []):
                    name = ls.get("name")
                    if name and name not in tech[tid]["log_sources"]:
                        tech[tid]["log_sources"].append(name)
    for v in tech.values():
        v["analytic_platforms"].sort()
        v["log_sources"].sort()
        v["strategies"].sort()
    dc_names = {o["id"]: o["name"] for o in objs if o["type"] == "x-mitre-data-component"}
    return tech, {
        "file": os.path.basename(ATTACK),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes": len(raw),
        "objects": len(objs),
        "attack_version": (bundle.get("spec_version") if isinstance(bundle.get("spec_version"), str) else None),
        "techniques": len(tech),
        "strategies": sum(1 for o in objs if o["type"] == "x-mitre-detection-strategy"),
        "analytics": sum(1 for o in objs if o["type"] == "x-mitre-analytic"),
        "components": sum(1 for o in objs if o["type"] == "x-mitre-data-component"),
        "data_sources": sum(1 for o in objs if o["type"] == "x-mitre-data-source"),
        "techniques_with_retired_field": sum(
            1 for o in objs if o["type"] == "attack-pattern" and "x_mitre_data_sources" in o),
        "dc_names": dc_names,
    }

TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")

def sigma():
    files = sorted(glob.glob(os.path.join(SIGMA, "rules", "**", "*.yml"), recursive=True))
    pin_rows = []
    rules, skipped = [], []
    for p in files:
        rel = os.path.relpath(p, SIGMA)
        with open(p, "rb") as fh:
            pin_rows.append({"path": rel, "sha256": hashlib.sha256(fh.read()).hexdigest()})
        try:
            y = yaml.safe_load(open(p, encoding="utf-8"))
        except Exception as e:
            skipped.append({"path": rel, "error": type(e).__name__})
            continue
        if not isinstance(y, dict) or "title" not in y:
            skipped.append({"path": rel, "error": "not a rule"})
            continue
        atk = []
        for t in (y.get("tags") or []):
            m = TAG.match(str(t).lower())
            if m:
                atk.append(m.group(1).upper())
        ls = y.get("logsource") or {}
        rules.append({
            "path": rel, "title": str(y.get("title")),
            "id": y.get("id"), "level": y.get("level"),
            "status": y.get("status"),
            "product": (ls.get("product") or None),
            "category": (ls.get("category") or None),
            "service": (ls.get("service") or None),
            "techniques": sorted(set(atk)),
            "has_aggregation": ("timeframe" in y) or ("timeframe" in (y.get("detection") or {})) or bool(re.search(
                r"\|\s*(count|sum|min|max|avg)\s*\(",
                yaml.safe_dump(y.get("detection") or {}, default_flow_style=False), re.I)),
            "has_correlation": "correlation" in y,
        })
    try:
        commit = subprocess.check_output(["git", "-C", SIGMA, "rev-parse", "HEAD"], text=True).strip()
        cdate = subprocess.check_output(["git", "-C", SIGMA, "log", "-1", "--format=%cI"], text=True).strip()
    except Exception:
        commit, cdate = None, None
    manifest = "".join("%s  %s\n" % (r["sha256"], r["path"]) for r in sorted(pin_rows, key=lambda x: x["path"]))
    manifest_sha = hashlib.sha256(manifest.encode()).hexdigest()
    by_dir = {}
    for d in ("rules", "rules-emerging-threats", "rules-threat-hunting", "rules-compliance",
              "rules-dfir", "rules-placeholder", "deprecated", "unsupported", "other"):
        by_dir[d] = len(glob.glob(os.path.join(SIGMA, d, "**", "*.yml"), recursive=True))
    return rules, skipped, {"dir": "SigmaHQ/sigma", "commit": commit, "commit_date": cdate,
                            "manifest_sha256": manifest_sha,
                            "rule_files": len(files), "files_by_dir": by_dir,
                            "scope": "rules/ only"}

def main():
    tech, meta = attack()
    dc_names = meta.pop("dc_names")
    rules, skipped, smeta = sigma()
    os.makedirs(os.path.join(ROOT, "data"), exist_ok=True)
    json.dump({"source": {k: v for k, v in meta.items()},
               "techniques": tech},
              open(os.path.join(ROOT, "data", "attack.json"), "w"), indent=1, sort_keys=True)
    json.dump({"source": smeta, "skipped": skipped, "rules": rules},
              open(os.path.join(ROOT, "data", "sigma.json"), "w"), indent=1, sort_keys=True)
    json.dump(dc_names, open(os.path.join(ROOT, "data", "components.json"), "w"), indent=1, sort_keys=True)
    print("techniques", len(tech), "| strategies", meta["strategies"],
          "| analytics", meta["analytics"], "| components", meta["components"],
          "| techniques carrying the retired field", meta["techniques_with_retired_field"])
    print("rules", len(rules), "| skipped", len(skipped), "| sigma commit", smeta["commit"])

if __name__ == "__main__":
    main()
