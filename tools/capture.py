#!/usr/bin/env python3
"""capture.py - read a Zeek log the way Zeek writes it, and say what it can feed.

A Zeek log carries its own schema in its header: #separator, #set_separator,
#empty_field, #unset_field, #path, #fields, #types. A reader that hard-codes column
positions is wrong on the next log, so this one reads the header and nothing else. `-`
is an unset cell and `(empty)` is an empty one; both are counted, not dropped.

The question it answers is the one netram already asks, with the reader's own file as
the input: MITRE names a set of log sources for a technique, and a capture can feed some
of them. A conn.log feeds flow records; it cannot feed DNS queries, however much the
technique wants them.

    python3 tools/capture.py datasets/zeek/conn.log T1046
    python3 netram.py T1046 --capture datasets/zeek/conn.log

The fields, the rows, the unset and empty counts and the malformed-row count are read
from the file. The one thing that is netram's own is the table below, which maps a Zeek
log path to the source names MITRE uses for network telemetry; the output says so every
time rather than leaving a reader to guess which half is measured.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# Zeek log path -> the MITRE log source names it can feed. netram's mapping, not
# MITRE's: ATT&CK names network telemetry as NSM:* and dns:* rather than by tool.
ZEEK_SOURCES = {
    "conn": ["zeek:conn", "NSM:Flow", "NSM:Connections", "NetFlow:Flow"],
    "dns": ["zeek:dns", "NSM:DNS", "dns:query", "dns:querylog"],
    "http": ["zeek:http", "NSM:Content", "NSM:TLS/HTTP"],
    "ssl": ["zeek:ssl", "NSM:TLS/HTTP", "IDS:TLSInspection"],
    "x509": ["zeek:x509", "IDS:TLSInspection"],
    "files": ["zeek:files", "NSM:Content"],
    "ssh": ["zeek:ssh", "network:auth"],
}

# What Zeek's documentation says a conn.log always carries.
# The families that are network telemetry, so "it cannot feed" names the sources a reader
# would expect from a Zeek log instead of dumping 120 names from every other family.
NETWORK_FAMILIES = {"nsm", "dns", "zeek", "ids", "nids", "wids", "otids", "netflow",
                    "network", "networkdevice", "vpcflowlogs", "nsx", "alb", "vpn",
                    "webproxy", "networkproxy", "perimeter", "wireless", "wlan", "traffic"}

CONN_REQUIRED = ["ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p", "proto"]


def unescape(value):
    """`\\x09` is a tab; Zeek writes the separator escaped."""
    if value.startswith("\\x") and len(value) == 4:
        try:
            return chr(int(value[2:], 16))
        except ValueError:
            return value
    if value == "\\t":
        return "\t"
    return value


def parse(text):
    """The header as a schema, and the rows read through it."""
    header = {}
    rows = []
    malformed = []
    for number, line in enumerate(text.splitlines(), 1):
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("###"):
                continue
            key, _, value = line[1:].partition("\t")
            if not _:
                key, _, value = line[1:].partition(" ")
            header[key.strip()] = value
            continue
        rows.append((number, line))
    problems = []
    separator = unescape(header.get("separator", "").strip())
    fields = header.get("fields", "").strip().split(separator) if separator else []
    if not separator:
        problems.append("the file has no #separator line, so it is not a Zeek log as Zeek writes one")
    if not fields:
        problems.append("the file has no #fields line, so there is no schema to read the rows with")
    path = header.get("path", "").strip()
    if not path:
        problems.append("the file has no #path line, so it does not say which log it is")
    unset = header.get("unset_field", "-").strip() or "-"
    empty = header.get("empty_field", "(empty)").strip() or "(empty)"
    parsed = []
    for number, line in rows:
        cells = line.split(separator) if separator else [line]
        if len(cells) != len(fields):
            malformed.append((number, len(cells)))
            continue
        parsed.append(cells)
    if path == "conn":
        missing = [f for f in CONN_REQUIRED if f not in fields]
        if missing:
            problems.append("a conn.log must carry %s; this one does not carry %s"
                            % (", ".join(CONN_REQUIRED), ", ".join(missing)))
    unset_cells = sum(1 for row in parsed for cell in row if cell == unset)
    empty_cells = sum(1 for row in parsed for cell in row if cell == empty)
    return {
        "path": path, "fields": fields, "types": header.get("types", "").strip().split(separator)
        if separator and header.get("types") else [], "separator": separator,
        "rows": parsed, "malformed": malformed, "unset": unset, "empty": empty,
        "unset_cells": unset_cells, "empty_cells": empty_cells, "problems": problems,
        "header": header,
    }


def answer(capture, technique, entry):
    """What this capture can feed for this technique, and what it cannot."""
    if capture["problems"]:
        return ["this file cannot be read as a Zeek log:"] + ["  " + p for p in capture["problems"]]
    path = capture["path"]
    named = entry.get("log_sources") or []
    can = ZEEK_SOURCES.get(path)
    lines = []
    if can is None:
        lines.append("a Zeek %s.log is not one of the %d paths netram maps to MITRE's log sources "
                     "(%s), so there is nothing to compare it with."
                     % (path, len(ZEEK_SOURCES), ", ".join(sorted(ZEEK_SOURCES))))
        return lines
    by_lower = {}
    for source in named:
        by_lower.setdefault(source.strip().lower(), source)
    feeds = []
    for source in can:
        if source.lower() in by_lower and by_lower[source.lower()] not in feeds:
            feeds.append(by_lower[source.lower()])
    fed = {f.lower() for f in feeds}
    cannot = [s for s in named if s.strip().lower() not in fed]
    network_cannot = [s for s in cannot if s.split(":")[0].strip().lower() in NETWORK_FAMILIES]
    lines.append("  your capture: Zeek %s.log - %d fields, %d rows, separator %r" % (
        path, len(capture["fields"]), len(capture["rows"]), capture["separator"]))
    lines.append("    %d unset cells (%s), %d empty cells (%s)%s" % (
        capture["unset_cells"], capture["unset"], capture["empty_cells"], capture["empty"],
        ", %d row%s did not match the header" % (len(capture["malformed"]),
                                                 "" if len(capture["malformed"]) == 1 else "s")
        if capture["malformed"] else ""))
    lines.append("  MITRE names %d log sources for %s; this capture feeds %d of them%s" % (
        len(named), technique, len(feeds), (": " + ", ".join(feeds)) if feeds else ""))
    if network_cannot:
        lines.append("  it cannot feed %d of the network sources MITRE names: %s%s" % (
            len(network_cannot), ", ".join(network_cannot[:6]),
            " and %d more" % (len(network_cannot) - 6) if len(network_cannot) > 6 else ""))
    rest = len(cannot) - len(network_cannot)
    if rest:
        lines.append("  the other %d named sources are not telemetry a Zeek %s.log carries at all"
                     % (rest, path))
    rules = entry.get("rules") or []
    zeek_rules = [r for r in rules if (r[2] or "").lower() == "zeek"]
    lines.append("  the corpus carries %d rule%s tagged %s, %d of them a zeek rule" % (
        len(rules), "" if len(rules) == 1 else "s", technique, len(zeek_rules)))
    lines.append("  the log path to MITRE source table is netram's; the fields, rows and counts "
                 "above are read from your file")
    return lines


def main(argv):
    if len(argv) < 2:
        print(__doc__.split("\n\n")[1])
        return 2
    source, technique = argv[0], argv[1].upper()
    text = sys.stdin.read() if source == "-" else open(source, encoding="utf-8", errors="replace").read()
    capture = parse(text)
    sys.path.insert(0, ROOT)
    import netram
    entry = netram.technique_entry(technique, netram.meta())
    if entry is None:
        print("%s: the corpus carries no rule tagged with this technique, so there is nothing "
              "to measure against." % technique)
        return 0
    print("%s (%s)" % (technique, entry.get("name") or ""))
    for line in answer(capture, technique, entry):
        print(line)
    return 0 if not capture["problems"] else 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
