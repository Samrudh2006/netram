#!/usr/bin/env python3
"""netram - ask the measurement a question, from the terminal.

    python3 netram.py T1059.001            a technique
    python3 netram.py T1059.001 --csv out.csv
    python3 netram.py my_rule.yml          a Sigma rule you wrote or downloaded
    cat my_rule.yml | python3 netram.py -  the same, from a pipe
    python3 netram.py --techniques         every technique the corpus tags
    python3 netram.py T1543.001 --sigma    a Sigma rule for the telemetry this technique is missing
    python3 netram.py T1046 --capture conn.log   what your Zeek log can feed for it
    python3 netram.py --sigma --list       the techniques where the corpus covers nothing MITRE names

Nothing to install: this reads data/ask/, which is committed, with the Python standard
library only. The page reads the same files, so the answer you get here and the answer
you get in a browser are the same answer from the same bytes.

What it answers: does MITRE's current detection model support a technique, which log
sources does it name for it, and do the corpus rules carrying that technique stay inside
those log sources? The joins are tools/measure.py's: a rule's product is mapped to the
ATT&CK platforms it can cover, and a rule is a family miss when its log source family
never appears among the log sources MITRE attaches to the technique it is tagged with.

The rule reader is deliberately small. It reads title, level, logsource product and
category and the attack.* tags off the rule's text, with no YAML library, because that is
all the question needs.

Exit codes: 0 an answer, including "the model is silent here" and "no rule carries this"
(both are answers); 2 the input could not be read or is neither a technique nor a rule;
3 the index is missing, which means this is not a clone of netram.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
INDEX = os.path.join(HERE, "data", "ask")
TECHNIQUE = re.compile(r"^[Tt]?(\d{4}(?:\.\d{3})?)$")
TAG = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)\b", re.IGNORECASE)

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


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def meta():
    path = os.path.join(INDEX, "techniques.json")
    if not os.path.exists(path):
        sys.stderr.write(
            "netram: there is no data/ask/techniques.json here.\n"
            "This reads the index committed with the repository, so run it from a clone:\n"
            "  git clone https://github.com/Samrudh2006/netram && cd netram && python3 netram.py T1059.001\n")
        raise SystemExit(3)
    return load(path)


def technique_entry(name, m):
    e = m["techniques"].get(name)
    if not e:
        return None
    path = os.path.join(INDEX, e["shard"] + ".json")
    if not os.path.exists(path):
        sys.stderr.write("netram: %s is listed in the index but data/ask/%s.json is missing\n"
                         % (name, e["shard"]))
        raise SystemExit(3)
    return load(path)["techniques"].get(name)


def norm_technique(text):
    mt = TECHNIQUE.match(text.strip())
    return ("T" + mt.group(1)).upper() if mt else None


def unquote(value):
    v = value.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v


def strip_comment(value):
    quote = None
    for i, ch in enumerate(value):
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and (i == 0 or value[i - 1] in " \t"):
            return value[:i].rstrip()
    return value


def parse_rule(text):
    out = {"title": None, "level": None, "product": None, "category": None, "techniques": []}
    block = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        top = re.match(r"^([A-Za-z_]+):\s*(.*)$", line)
        if top:
            key, value = top.group(1).lower(), strip_comment(top.group(2).strip())
            block = key if value == "" else None
            if key == "title" and value:
                out["title"] = unquote(value)
            elif key == "level" and value:
                out["level"] = unquote(value).lower()
            elif key == "tags" and value.startswith("["):
                out["techniques"].extend(t.upper() for t in TAG.findall(value))
            continue
        if block == "logsource":
            m = re.match(r"^\s+([A-Za-z_]+):\s*(.+)$", line)
            if m and m.group(1).lower() in ("product", "category"):
                out[m.group(1).lower()] = unquote(strip_comment(m.group(2)))
        elif block == "tags":
            t = re.match(r"^\s*-\s*(.+)$", line)
            if t:
                out["techniques"].extend(x.upper() for x in TAG.findall(t.group(1)))
    seen, tags = set(), []
    for t in out["techniques"]:
        if t not in seen:
            seen.add(t)
            tags.append(t)
    out["techniques"] = tags
    return out


def model_line(v):
    if not v["strategies"]:
        return ("MITRE's model carries no detection strategy for this technique, so no rule can be "
                "validated against it: the model is silent here, not the rule")
    bits = ["%d detection strateg%s" % (v["strategies"], "y" if v["strategies"] == 1 else "ies")]
    if v["components"]:
        bits.append("%d data component%s" % (v["components"], "" if v["components"] == 1 else "s"))
    if v["platforms"]:
        bits.append("platforms %s" % ", ".join(v["platforms"]))
    return "MITRE's model: " + ", ".join(bits)


def sources_line(v):
    if not v["log_sources"]:
        return "the model names no log source for it"
    ls = v["log_sources"]
    head = ", ".join(ls[:6])
    more = "" if len(ls) <= 6 else " and %d more" % (len(ls) - 6)
    return "%d log source%s named: %s%s" % (len(ls), "" if len(ls) == 1 else "s", head, more)


def family_of(product):
    return FAMILY_OF_PRODUCT.get((product or "").lower())


def render_technique(name, v, m):
    out = ["%s%s - %s" % (name, " (%s)" % v["name"] if v["name"] else "",
                          v["tactic"] or "no tactic")]
    out.append("  " + model_line(v))
    out.append("  " + sources_line(v))
    rules = v["rules"]
    misses = [r for r in rules if r[5]]
    matched = [r for r in rules if r[6] is True]
    unmapped = [r for r in rules if r[6] is None]
    out.append("")
    out.append("  the corpus tags %d rule%s with it%s" % (
        len(rules), "" if len(rules) == 1 else "s",
        "" if not rules else ": %d whose product's platform MITRE's analytics name, %d whose does not, "
        "%d from a product with no platform mapping" % (len(matched), len(rules) - len(matched) - len(unmapped),
                                                       len(unmapped))))
    if misses:
        out.append("  %d of them carry a logsource family MITRE never names for it: the tag has nothing"
                   % len(misses))
        out.append("  behind it in that telemetry")
    elif rules:
        out.append("  every one of them stays inside a log source MITRE names for it")
    for r in rules[:5]:
        out.append("    %-11s %-28s %s" % (r[4], (r[1] or "")[:28], r[0]))
    if len(rules) > 5:
        out.append("    ... %d more, in the CSV" % (len(rules) - 5))
    return out


def render_rule(rule, m):
    out = ["your rule: %s%s" % (rule["title"] or "(untitled)",
                                ", level %s" % rule["level"] if rule["level"] else ""),
           "  logsource: %s" % " / ".join([x for x in (rule["product"], rule["category"]) if x] or ["(none)"])]
    platforms = PRODUCT_PLATFORMS.get((rule["product"] or "").lower())
    out.append("  platform: %s" % (", ".join(platforms) if platforms
                                   else "no ATT&CK platform is mapped to this product, so the platform hop "
                                        "cannot be decided for it"))
    if not rule["techniques"]:
        out.append("")
        out.append("This rule carries no attack.tXXXX tag, so there is no technique to check the model against.")
        return out
    out.append("")
    for t in rule["techniques"]:
        v = technique_entry(t, m)
        if v is None:
            out.append("%s: the corpus in this index carries no rule for this technique" % t)
            continue
        out.append("%s%s" % (t, " (%s)" % v["name"] if v["name"] else ""))
        out.append("  " + model_line(v))
        out.append("  " + sources_line(v))
        if platforms:
            named = v["platforms"]
            if named:
                out.append("  your product's platform %s %s among the platforms MITRE's analytics name (%s)"
                           % (", ".join(platforms),
                              "appears" if set(platforms) & set(named) else "does not appear",
                              ", ".join(named)))
            else:
                out.append("  the model names no platform for this technique, so the platform hop cannot be decided")
        fam = family_of(rule["product"])
        if fam and v["log_sources"]:
            if any(ls.startswith(fam) for ls in v["log_sources"]):
                out.append("  your logsource family %s is one MITRE names for it" % fam)
            else:
                out.append("  your logsource family %s appears in none of the %d log sources MITRE names"
                           % (fam, len(v["log_sources"])))
                out.append("  for it: the tag has nothing behind it in this telemetry")
        out.append("")
    return out


def rows_of(name, v):
    return [[name, r[4], r[2], r[3], r[1] or "", r[0],
             "family-miss" if r[5] else "", {True: "platform-match", False: "platform-miss",
                                             None: "unmapped"}[r[6]]] for r in v["rules"]]


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.split("\n\n")[1])
        return 0 if argv else 2
    if "--capture" in argv:
        # A Zeek log is read by its own header, so this needs the file and a technique.
        sys.path.insert(0, os.path.join(HERE, "tools"))
        import capture
        rest = [a for a in argv if a != "--capture"]
        if len(rest) != 2:
            print("netram: --capture takes a technique and a log: netram.py T1046 --capture conn.log")
            return 2
        technique, path = rest[0].upper(), rest[1]
        text = sys.stdin.read() if path == "-" else open(path, encoding="utf-8", errors="replace").read()
        cap = capture.parse(text)
        entry = technique_entry(technique, meta())
        if entry is None:
            print("%s: the corpus carries no rule tagged with this technique, so there is nothing "
                  "to measure a capture against." % technique)
            return 0
        print("%s%s" % (technique, " (%s)" % entry["name"] if entry["name"] else ""))
        for line in capture.answer(cap, technique, entry):
            print(line)
        return 0 if not cap["problems"] else 2
    if "--sigma" in argv:
        # The stub writer lives in tools/ because it is a generator, not a reader of the
        # index; it reads the same data/ask shards this file does.
        sys.path.insert(0, os.path.join(HERE, "tools"))
        import sigma_stub
        rest = [a for a in argv if a != "--sigma"]
        if not rest:
            print("netram: --sigma needs a technique id, or --list or --out DIR for the whole set")
            return 2
        return sigma_stub.main(rest)
    m = meta()
    if argv[0] == "--techniques":
        for t, e in sorted(m["techniques"].items()):
            print("%-12s %4d rule%s  %s" % (t, e["rules"], "" if e["rules"] == 1 else "s",
                                            "no detection strategy" if not e["strategies"]
                                            else "%d strateg%s" % (e["strategies"], "y" if e["strategies"] == 1 else "ies")))
        return 0
    want_json = "--json" in argv
    md_out = csv_out = None
    rest, i = [], 0
    while i < len(argv):
        a = argv[i]
        if a == "--md":
            i += 1
            md_out = argv[i] if i < len(argv) else None
        elif a == "--csv":
            i += 1
            csv_out = argv[i] if i < len(argv) else None
        elif a != "--json":
            rest.append(a)
        i += 1
    if not rest:
        print(__doc__.split("\n\n")[1])
        return 2
    source = rest[0]
    if source == "-" or os.path.exists(source):
        text = sys.stdin.read() if source == "-" else open(source, encoding="utf-8", errors="replace").read()
        rule = parse_rule(text)
        if not (rule["title"] or rule["techniques"] or rule["product"] or rule["level"]):
            sys.stderr.write("netram: %s has none of title, level, logsource or tags, so it is not a Sigma "
                             "rule and there is no technique to check\n" % ("stdin" if source == "-" else source))
            return 2
        lines = render_rule(rule, m)
        ans = {"input": {"kind": "rule"}, "rule": rule,
               "answers": [{"technique": t, "model": technique_entry(t, m)} for t in rule["techniques"]]}
    else:
        tech = norm_technique(source)
        if tech is None:
            sys.stderr.write("netram: %r is not a technique id and not a file that exists here.\n"
                             "  a technique looks like T1059.001; a rule is a path to a .yml file; - reads stdin.\n"
                             "  python3 netram.py --techniques lists the %d the corpus tags.\n"
                             % (source, m["totals"]["techniques_tagged_by_corpus"]))
            return 2
        v = technique_entry(tech, m)
        if v is None:
            known = (m.get("model") or {}).get(tech)
            near = [t for t in sorted(m["techniques"]) if t.startswith(tech[:5])][:5]
            print("%s%s: the corpus carries no rule tagged with this technique." % (
                tech, " (%s)" % known["name"] if known and known.get("name") else ""))
            print("")
            if known:
                if known["strategies"]:
                    print("MITRE's model does carry %d detection strateg%s for it, so the gap is the "
                          "library's, not the model's." % (known["strategies"],
                                                           "y" if known["strategies"] == 1 else "ies"))
                else:
                    print("MITRE's model carries no detection strategy for it either, so there is "
                          "nothing here to validate a rule against.")
            print("The index holds %d techniques the corpus tags, of %d in the model. %s" % (
                m["totals"]["techniques_tagged_by_corpus"], m["totals"]["techniques_in_model"],
                ("Nearby: " + ", ".join(near)) if near else "No technique shares that prefix."))
            print("corpus: attack-stix-data enterprise sha256 %s, SigmaHQ/sigma @ %s"
                  % (m["corpus"]["attack"]["sha256"][:16], (m["corpus"]["sigma"].get("commit") or "")[:7]))
            return 0
        lines = render_technique(tech, v, m)
        ans = {"input": {"kind": "technique", "value": tech}, "technique": tech, "model": v}
    ans["corpus"] = m["corpus"]
    if csv_out:
        import csv
        import io
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["technique", "level", "product", "category", "title", "path", "family", "platform"])
        if ans["input"]["kind"] == "technique":
            for r in rows_of(ans["technique"], ans["model"]):
                w.writerow(r)
        else:
            for a in ans["answers"]:
                if a["model"]:
                    for r in rows_of(a["technique"], a["model"]):
                        w.writerow(r)
        open(csv_out, "w", encoding="utf-8", newline="").write(buf.getvalue())
        print("wrote %s" % csv_out, file=sys.stderr)
    if md_out:
        body = ["## " + (ans.get("technique") or (ans["rule"]["title"] or "(untitled rule)"))]
        if ans["input"]["kind"] == "technique":
            v = ans["model"]
            body += ["", model_line(v), "", sources_line(v), "", "| level | rule | path |", "| --- | --- | --- |"]
            for r in v["rules"]:
                body.append("| %s | %s | `%s` |" % (r[4], r[1] or "", r[0]))
        else:
            body += ["", "logsource %s" % " / ".join([x for x in (ans["rule"]["product"], ans["rule"]["category"]) if x])]
            for a in ans["answers"]:
                if a["model"]:
                    body += ["", "**%s** - %s" % (a["technique"], model_line(a["model"]))]
        body += ["", "Source: attack-stix-data enterprise sha256 `%s`; SigmaHQ/sigma @ `%s` manifest `%s`."
                 % (m["corpus"]["attack"]["sha256"], (m["corpus"]["sigma"].get("commit") or ""),
                    (m["corpus"]["sigma"].get("manifest_sha256") or ""))]
        open(md_out, "w", encoding="utf-8").write("\n".join(body) + "\n")
        print("wrote %s" % md_out, file=sys.stderr)
    if want_json:
        print(json.dumps(ans, indent=1, sort_keys=True))
    else:
        print("\n".join(lines))
        print("")
        print("corpus: attack-stix-data enterprise sha256 %s, SigmaHQ/sigma @ %s (%s), manifest %s"
              % (m["corpus"]["attack"]["sha256"][:16],
                 (m["corpus"]["sigma"].get("commit") or "")[:7],
                 (m["corpus"]["sigma"].get("commit_date") or "")[:10],
                 (m["corpus"]["sigma"].get("manifest_sha256") or "")[:16]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
