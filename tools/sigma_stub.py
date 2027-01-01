#!/usr/bin/env python3
"""sigma_stub.py - turn a measured telemetry gap into a Sigma rule to start from.

netram measures, for every technique the corpus tags, whether the rules' log source
families are families MITRE's own detection model names for that technique. For 53 of
the 390 tagged techniques none of them is: the page says the gap is the library's. This
turns that sentence into a file an analyst can open - a Sigma rule whose logsource is a
telemetry source MITRE names and the corpus does not touch.

    python3 tools/sigma_stub.py T1059.002        one stub, to stdout
    python3 tools/sigma_stub.py --list           the techniques that have this gap
    python3 tools/sigma_stub.py --out stubs/     one file per technique

A stub is not a detection, and it says so in its own description. Its selection is the
technique's name as a keyword; the fields this telemetry carries are the analyst's to
write. What the stub gets right, and a hand-written rule usually does not, is the
logsource: the source MITRE names for the technique, spelled the way Sigma spells it.

Shape: loghawk (github.com/Samrudh2006/loghawk, loghawk/export.py to_sigma) already
exports Sigma, and its shape is the reference here - the same field order, status
experimental, uuid5 ids, the attack.tXXXX tag form. Two differences are on purpose and
named where they are made: the detection block is keywords rather than a selection of
event fields, because a stub has none, and level is always low, because a stub has no
measured severity. Change one emitter, change the other.
"""
import glob
import json
import os
import sys
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ASK = os.path.join(ROOT, "data", "ask")

# The id namespace. loghawk uses uuid5 over its own namespace and the rule id; this does
# the same over "netram:<technique>:<family>", so a stub's id is stable across runs and
# two stubs for one technique are two ids.
NS = uuid.UUID("9d2c1b7a-4e63-5f08-b1a2-7c5d3e4f6a91")

# MITRE log source families that Sigma models, and the logsource each maps to. Only
# families in here are proposed: a stub whose logsource Sigma has no word for would be a
# file that compiles and says nothing.
WINDOWS_SERVICES = {"security", "sysmon", "powershell", "system", "application",
                    "taskscheduler", "wmi"}
FAMILIES = {
    "wineventlog": "windows",
    "auditd": "linux",
    "macos": "macos",
    "aws": "aws",
    "azure": "azure",
    "m365": "m365",
    "kubernetes": "kubernetes",
}

# Which family to propose, in the order the technique's own platforms are listed by
# MITRE: the first platform it runs on is the telemetry an analyst is most likely to
# have, and a stub for it is the one that gets written.
PLATFORM_FAMILIES = {
    "Windows": ["wineventlog"],
    "Linux": ["auditd"],
    "macOS": ["macos"],
    "IaaS": ["aws", "azure", "gcp"],
    "SaaS": ["m365", "azure"],
    "Identity Provider": ["azure", "m365"],
    "Office Suite": ["m365"],
    "Containers": ["kubernetes"],
}

# Within a family, the channel that carries the technique's events beats the channel
# that merely happens to sort first: Sysmon and Security before Application.
CHANNEL_ORDER = {
    "wineventlog": ["sysmon", "security", "powershell", "taskscheduler", "wmi", "system", "application"],
    "aws": ["cloudtrail"],
    "azure": ["signinlogs", "auditlogs", "activity"],
    "m365": ["audit", "exchange", "defender"],
    "kubernetes": ["audit", "apiserver"],
}

# The product a rule's logsource carries, to the family MITRE names. The same map
# netram.py uses, kept here so this file can be read on its own.
FAMILY_OF_PRODUCT = {
    "windows": "wineventlog", "linux": "linux", "macos": "macos", "aws": "aws",
    "azure": "azure", "gcp": "gcp", "m365": "m365", "okta": "okta", "zeek": "zeek",
    "kubernetes": "kubernetes",
}


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def shards():
    for path in sorted(glob.glob(os.path.join(ASK, "T*.json"))):
        yield load(path)["techniques"]


def named_families(entry):
    out = set()
    for source in entry.get("log_sources") or []:
        out.add(source.split(":", 1)[0].strip().lower())
    return out


def covered_families(entry):
    out = set()
    for rule in entry.get("rules") or []:
        product = rule[2]
        if product:
            out.add(FAMILY_OF_PRODUCT.get(product, product.lower()))
    return out


def is_gap(entry):
    """Every rule tagged with the technique sits outside the families MITRE names.

    Column 5 of a rule row is the page's own family-miss flag, written by
    tools/ask_index.py, so this reads the measurement rather than repeating it: a
    technique is a gap when no rule row of its carries a family MITRE names.
    """
    rules = entry.get("rules") or []
    return bool(rules) and all(rule[5] for rule in rules)


def sigma_logsource(source):
    """The Sigma logsource for a MITRE log source name, or None if Sigma has no word for it."""
    if ":" not in source:
        return None
    family, channel = source.split(":", 1)
    family = family.strip().lower()
    channel = channel.strip().lower()
    if family == "wineventlog":
        return {"product": "windows", "service": channel} if channel in WINDOWS_SERVICES else None
    if family == "auditd":
        return {"product": "linux", "service": "auditd"}
    if family == "macos":
        return {"product": "macos", "category": "process_creation"}
    if family == "aws":
        return {"product": "aws", "service": channel} if channel in {"cloudtrail"} else None
    if family == "azure":
        return {"product": "azure", "service": channel} if channel in {
            "signinlogs", "activity", "auditlogs"} else None
    if family == "m365":
        return {"product": "m365", "service": channel} if channel in {
            "audit", "exchange", "defender"} else None
    if family == "kubernetes":
        return {"product": "kubernetes", "service": channel} if channel in {
            "audit", "apiserver"} else None
    return None


def family_order(entry):
    """Families to try, in the order this technique's platforms are listed."""
    order = []
    for platform in entry.get("platforms") or []:
        for family in PLATFORM_FAMILIES.get(platform, []):
            if family in FAMILIES and family not in order:
                order.append(family)
    for family in FAMILIES:
        if family not in order:
            order.append(family)
    return order


def channel_rank(family, source):
    channel = source.split(":", 1)[1].strip().lower()
    order = CHANNEL_ORDER.get(family) or []
    return (order.index(channel) if channel in order else len(order), source)


def pick_source(entry):
    """The MITRE log source to write the stub for, and why, or (None, why not).

    A family the corpus does not carry for this technique wins over one it does: the
    stub is worth more where nothing exists than where something does.
    """
    named = entry.get("log_sources") or []
    covered = covered_families(entry)
    by_family = {}
    for source in named:
        if sigma_logsource(source) is None:
            continue
        by_family.setdefault(source.split(":", 1)[0].strip().lower(), []).append(source)
    order = family_order(entry)
    on_platform = [f for f in order if any(f in PLATFORM_FAMILIES.get(p, [])
                                          for p in entry.get("platforms") or [])]
    candidates = [f for f in order if f in by_family and (not on_platform or f in on_platform)]
    if not candidates:
        candidates = [f for f in order if f in by_family]
    for want_uncovered in (True, False):
        for family in candidates:
            if want_uncovered and family in covered:
                continue
            source = sorted(by_family[family], key=lambda s: channel_rank(family, s))[0]
            why = ("this family is one the corpus does not carry for this technique"
                   if family not in covered else
                   "the corpus carries rules in this family, but none inside a family MITRE names")
            return source, sigma_logsource(source), why
    if not named:
        return None, None, "MITRE names no log source for it at all"
    return None, None, ("none of the %d log sources MITRE names here (%s) is a log Sigma has a "
                        "logsource for" % (len(named), ", ".join(named[:4])))


def attack_url(technique):
    head, _, sub = technique.partition(".")
    return "https://attack.mitre.org/techniques/%s/%s" % (head, (sub + "/") if sub else "")


def quote(text):
    text = str(text)
    if any(c in text for c in ":#{}[]&*!|>'\"%@`") or text != text.strip():
        return '"%s"' % text.replace('"', '\\"')
    return text


def render(technique, entry, source, logsource, why):
    """One Sigma document, in loghawk's field order."""
    name = entry.get("name") or technique
    rules = len(entry.get("rules") or [])
    channel = source.split(":", 1)[1].strip() if ":" in source else ""
    stand_in = ""
    if channel and logsource.get("service") != channel.lower():
        stand_in = (" Sigma has no logsource for %s itself; %s is the stand-in, so the fields "
                    "below have to be read against the telemetry you actually collect." % (
                        source, " / ".join("%s %s" % kv for kv in logsource.items())))
    families = sorted(named_families(entry))
    lines = [
        "title: %s" % quote("%s %s over %s, which the corpus does not cover" % (technique, name, source)),
        "id: %s" % uuid.uuid5(NS, "netram:%s:%s" % (technique, source)),
        "status: experimental",
        "description: %s" % quote(
            "A starting rule, not a detection. netram measured %d rule%s tagged %s (%s) and none of "
            "them carries a log source family MITRE's detection model names for it: MITRE names %s "
            "and the corpus carries no rule there. The keywords below are the "
            "technique's name and nothing else; write the fields this telemetry actually carries "
            "before you rely on this rule.%s" % (
                rules, "" if rules == 1 else "s", technique, name, source, stand_in)),
        "references:",
        "  - %s" % attack_url(technique),
        "  - https://github.com/Samrudh2006/netram",
        "author: Samrudh Dwivedula",
        "logsource:",
    ]
    for key in ("product", "category", "service"):
        if key in logsource:
            lines.append("  %s: %s" % (key, logsource[key]))
    lines += [
        "detection:",
        "  keywords:",
        "    - %s" % quote(name.lower()),
        "  condition: keywords",
        "falsepositives:",
        "  - %s" % quote("A match on the technique's name over this telemetry; expect benign hits "
                        "until the selection is written"),
        "level: low",
        "tags:",
        "  - attack.%s" % technique.lower(),
    ]
    return "\n".join(lines) + "\n"


def stubs():
    """Every gap technique with a stub that can be written: (technique, entry, source, logsource, text)."""
    out = []
    for shard in shards():
        for technique, entry in sorted(shard.items()):
            if not is_gap(entry):
                continue
            source, logsource, why = pick_source(entry)
            if source is None:
                out.append((technique, entry, None, None, why))
                continue
            out.append((technique, entry, source, logsource, render(technique, entry, source, logsource, why)))
    return out


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__.split("\n\n")[1])
        return 0 if argv else 2
    rows = stubs()
    if argv[0] == "--list":
        written = [r for r in rows if r[4] and r[2]]
        for technique, entry, source, _, _ in written:
            print("%-12s %-34s %d rule%s -> %s" % (
                technique, (entry.get("name") or "")[:34], len(entry.get("rules") or []),
                "" if len(entry.get("rules") or []) == 1 else "s", source))
        for technique, entry, source, _, why in rows:
            if source is None:
                print("%-12s %-34s no stub: %s" % (technique, (entry.get("name") or "")[:34], why))
        print("")
        print("%d techniques where the gap is the library's; %d have a stub Sigma can compile." % (
            len(rows), len(written)))
        return 0
    if argv[0] == "--out":
        if len(argv) < 2:
            sys.stderr.write("netram: --out needs a directory\n")
            return 2
        target = argv[1]
        os.makedirs(target, exist_ok=True)
        written = 0
        for technique, entry, source, _, text in rows:
            if source is None:
                continue
            path = os.path.join(target, "%s.yml" % technique)
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
            written += 1
        print("wrote %d stubs to %s" % (written, target))
        return 0
    technique = argv[0].upper()
    for tid, entry, source, _, text in rows:
        if tid == technique:
            if source is None:
                print("%s (%s): the corpus has no rule inside a family MITRE names, and %s." % (
                    tid, entry.get("name"), text))
                return 0
            sys.stdout.write(text)
            return 0
    known = None
    for shard in shards():
        if technique in shard:
            known = shard[technique]
            break
    if known is None:
        sys.stderr.write("netram: %s is not a technique this index holds\n" % technique)
        return 2
    print("%s (%s): the corpus's rules for it stay inside a family MITRE names, so there is no gap "
          "to write a stub for." % (technique, known.get("name")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
