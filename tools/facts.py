#!/usr/bin/env python3
"""Write FACTS.md from results/measurement.json, so the page and the facts page
cannot drift apart. `--check` exits 1 if FACTS.md is not what the measurement
says it should be; CI runs that, so a number edited in one place and not the
other fails the build instead of shipping."""
import json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def build():
    m = json.load(open(os.path.join(ROOT, "results", "measurement.json")))
    f, c, b, s = m["funnel"], m["catalog"], m["collection_bill"], m["sources"]
    lv = m["levels"]
    rows = [
        ("techniques in the pinned ATT&CK bundle", c["techniques"],
         "python3 -c \"import json;d=json.load(open('data/attack.json'));print(len(d['techniques']))\""),
        ("techniques still carrying the retired `x_mitre_data_sources` field", c["techniques_carrying_retired_field"],
         "python3 tools/pin.py   # prints the count; it reads the raw bundle's objects"),
        ("techniques with a detection strategy", c["with_strategy"],
         "python3 -c \"import json;d=json.load(open('data/attack.json'));print(sum(1 for t in d['techniques'].values() if t['strategies']))\""),
        ("techniques with no detection strategy at all", c["without_strategy"],
         "python3 -c \"import json;d=json.load(open('data/attack.json'));print(sum(1 for t in d['techniques'].values() if not t['strategies']))\""),
        ("techniques whose strategies name no log source", c["without_component"],
         "python3 -c \"import json;d=json.load(open('data/attack.json'));print(sum(1 for t in d['techniques'].values() if not t['components']))\""),
        ("detection strategies in the bundle", c["strategies"], "python3 tools/pin.py"),
        ("analytics in the bundle", c["analytics"], "python3 tools/pin.py"),
        ("data components in the bundle", c["components"], "python3 tools/pin.py"),
        ("Sigma rule files parsed", f["rules_parsed"], "python3 tools/measure.py"),
        ("rules carrying an ATT&CK technique tag", f["rules_tagged"], "python3 tools/measure.py"),
        ("rule-technique instances", f["rule_technique_instances"], "python3 tools/measure.py"),
        ("distinct techniques the library tags", f["distinct_techniques"], "python3 tools/measure.py"),
        ("instances whose technique has a log source", f["instances_with_log_source"], "python3 tools/measure.py"),
        ("instances whose rule logsource maps to a platform", f["instances_mapped_logsource"], "python3 tools/measure.py"),
        ("instances where that platform matches an analytic", f["instances_platform_match"], "python3 tools/measure.py"),
        ("tagged rules with an unmapped logsource product", f["rules_unmapped_logsource"], "python3 tools/measure.py"),
        ("instances where the rule's log source family is absent from MITRE's", f["instances_family_miss"], "python3 tools/measure.py"),
        ("distinct log sources the tagged techniques require", b["distinct_log_sources"],
         "python3 -c \"import json;m=json.load(open('results/measurement.json'));print(m['collection_bill']['distinct_log_sources'])\""),
        ("log source families", len(b["families"]), "python3 tools/measure.py"),
        ("tagged rules at level high / medium / low / critical / informational",
         "%d / %d / %d / %d / %d" % (lv.get("high", 0), lv.get("medium", 0), lv.get("low", 0),
                                     lv.get("critical", 0), lv.get("informational", 0)), "python3 tools/measure.py"),
        ("rules using an aggregation form, in `rules/`", m["aggregation_rules"],
         "grep -rln -E '\\| *(count|sum|min|max|avg)\\s*\\(' rules | wc -l   # plus grep -rl 'timeframe:' rules | wc -l"),
        ("rules using a correlation section", m["correlation_rules"], "grep -rl '^correlation:' rules | wc -l"),
    ]
    out = []
    out.append("# FACTS\n")
    out.append("Every figure on the page, with the command that reproduces it. Generated from")
    out.append("`results/measurement.json` by `tools/facts.py`; `tools/facts.py --check` fails when this")
    out.append("file and the measurement disagree, so the page and this page cannot drift apart.\n")
    out.append("## Sources, pinned\n")
    out.append("- ATT&CK bundle: `%s`, %d bytes, sha256 `%s`" % (s["attack"]["file"], s["attack"]["bytes"], s["attack"]["sha256"]))
    out.append("- Sigma corpus: `%s` at commit `%s` (%s), scope `%s`, %d files, %d unparseable" % (
        s["sigma"]["dir"], s["sigma"]["commit"], s["sigma"].get("commit_date"), s["sigma"]["scope"],
        s["sigma"]["rule_files"], s["sigma_rules_skipped"]))
    dirs = s["sigma"].get("files_by_dir") or {}
    out.append("- Files per directory in that clone: " + ", ".join("%s %d" % (k, v) for k, v in dirs.items()) + ".")
    out.append("- Measurement report sha256: `%s`\n" % m["report_sha256"])
    out.append("## Numbers\n")
    out.append("| figure | value | reproduce |")
    out.append("| --- | --- | --- |")
    for label, value, cmd in rows:
        out.append("| %s | %s | `%s` |" % (label, value, cmd))
    out.append("")
    out.append("## What the two engines do\n")
    out.append("`tools/measure.py` computes every figure above in Python from `data/attack.json` and")
    out.append("`data/sigma.json`. `src/engine.js` recomputes the same fields in JavaScript from the same")
    out.append("files. `tools/engine_check.py` diffs them field by field and exits non-zero on any")
    out.append("disagreement; CI runs it, so a number cannot exist in one engine only.\n")
    out.append("## Not claimed\n")
    out.append("- Not a claim that a rule is wrong. A rule can detect real behaviour under a tag MITRE has")
    out.append("  no strategy for; the tag is the library's own statement and netram measures the statement.")
    out.append("- Not MITRE's own product-to-platform mapping. `tools/measure.py` carries a published table;")
    out.append("  a product absent from it is counted as unmapped, never guessed.")
    out.append("- Not the whole SigmaHQ repository. The corpus is `rules/` at one commit; every other")
    out.append("  directory in the clone is counted above and left out of the measurement.")
    return "\n".join(out) + "\n"

def main():
    text = build()
    path = os.path.join(ROOT, "FACTS.md")
    if "--check" in sys.argv:
        cur = open(path).read() if os.path.exists(path) else ""
        if cur != text:
            print("FACTS.md does not match results/measurement.json; run python3 tools/facts.py")
            return 1
        print("FACTS.md matches the measurement")
        return 0
    open(path, "w").write(text)
    print("wrote FACTS.md")
    return 0

if __name__ == "__main__":
    sys.exit(main())
