#!/usr/bin/env python3
"""capture_check.py - prove the Zeek reader reads the header, not the column positions.

The claim is that a real Zeek log in gives a real answer out, and that the answer does
not change when the columns move - because Zeek's header is the schema and a reader that
counts columns is wrong on the next log. So this:

  1. checks the committed fixture is the file its README pins, by sha256;
  2. reads it and checks the header was used: 22 fields, 34 rows, every row matched, the
     unset cells counted;
  3. reorders #fields and every row with it, and requires the answer to be identical -
     the same test Zeek's own #fields line exists for;
  4. renames #path to dns and requires the answer to change to the DNS sources, which is
     the mapping being exercised rather than the file;
  5. feeds it things that are not Zeek logs - no header, a short row, a conn.log with no
     proto column - and requires an honest refusal that names what is missing, not a
     traceback and not a silent pass;
  6. runs the command line as a reader would.

    python3 tools/capture_check.py        check
Exit 0 all good, 1 a claim failed.
"""
import hashlib
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import capture  # noqa: E402

FIXTURE = os.path.join(ROOT, "datasets", "zeek", "conn.log")
PINNED = "ef8a120837353df085c41045653a3563a96fbff2575a0bad7dd492d73d6a360a"
TECHNIQUE = "T1046"


def entry_for(technique):
    sys.path.insert(0, ROOT)
    import netram
    return netram.technique_entry(technique, netram.meta())


def reorder(text):
    """Move the last field to the front, header and every row together."""
    lines = text.splitlines()
    out = []
    fields = None
    for line in lines:
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
            order = [fields[-1]] + fields[:-1]
            out.append("#fields\t" + "\t".join(order))
            continue
        if line.startswith("#types"):
            types = line.split("\t")[1:]
            out.append("#types\t" + "\t".join([types[-1]] + types[:-1]))
            continue
        if not line.startswith("#") and line.strip() and fields:
            cells = line.split("\t")
            if len(cells) == len(fields):
                out.append("\t".join([cells[-1]] + cells[:-1]))
                continue
        out.append(line)
    return "\n".join(out) + "\n"


def main():
    failures = []

    raw = open(FIXTURE, encoding="utf-8").read()
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    if digest != PINNED:
        failures.append("datasets/zeek/conn.log is %s, not the %s its README pins" % (digest[:16], PINNED[:16]))

    entry = entry_for(TECHNIQUE)
    base = capture.parse(raw)
    if len(base["fields"]) != 22:
        failures.append("read %d fields, the log carries 22" % len(base["fields"]))
    if len(base["rows"]) != 34:
        failures.append("read %d rows, the log carries 34" % len(base["rows"]))
    if base["malformed"]:
        failures.append("%d rows did not match the header" % len(base["malformed"]))
    if base["unset_cells"] != 54:
        failures.append("counted %d unset cells, the log carries 54" % base["unset_cells"])
    if base["problems"]:
        failures.append("the real log was refused: %s" % base["problems"])
    first = capture.answer(base, TECHNIQUE, entry)
    feeds = [line for line in first if "this capture feeds" in line]
    if not feeds or "zeek:conn" not in feeds[0]:
        failures.append("the conn.log answer does not name zeek:conn: %s" % feeds)

    moved = capture.parse(reorder(raw))
    if capture.answer(moved, TECHNIQUE, entry) != first:
        failures.append("the answer changed when the columns moved, so it is reading positions")

    as_dns = capture.parse(raw.replace("#path\tconn", "#path\tdns"))
    dns = capture.answer(as_dns, TECHNIQUE, entry)
    if not any("NSM:DNS" in line for line in dns):
        failures.append("a dns.log does not name NSM:DNS")
    if capture.answer(as_dns, TECHNIQUE, entry) == first:
        failures.append("renaming the log to dns did not change the answer")

    headerless = capture.parse("\n".join(l for l in raw.splitlines() if not l.startswith("#")) + "\n")
    if len(headerless["problems"]) != 3:
        failures.append("a headerless file gave %d problems, not 3: %s" % (
            len(headerless["problems"]), headerless["problems"]))
    if "not a Zeek log" not in headerless["problems"][0]:
        failures.append("the headerless refusal does not say what is wrong")

    short = capture.parse(raw.replace("\n#types", "\n#types", 1).splitlines()[0] + "\n" +
                          "\n".join(raw.splitlines()[1:]) + "\nbroken\trow\n")
    if len(short["malformed"]) != 1:
        failures.append("a row with the wrong number of cells was not counted as malformed")

    no_proto = capture.parse(raw.replace("\tproto\t", "\tservice\t", 1))
    if not any("proto" in p for p in no_proto["problems"]):
        failures.append("a conn.log with no proto column was not refused for it: %s" % no_proto["problems"])

    cli = subprocess.run([sys.executable, os.path.join(ROOT, "netram.py"), TECHNIQUE,
                          "--capture", FIXTURE], capture_output=True, text=True)
    if cli.returncode != 0 or "zeek:conn" not in cli.stdout:
        failures.append("netram.py --capture exited %d: %s" % (cli.returncode, cli.stdout[-200:]))
    cli_bad = subprocess.run([sys.executable, os.path.join(ROOT, "netram.py"), TECHNIQUE,
                              "--capture", "-"], input="not a zeek log\n", capture_output=True, text=True)
    if cli_bad.returncode != 2 or "cannot be read as a Zeek log" not in cli_bad.stdout:
        failures.append("a file that is not a Zeek log exited %d, not 2" % cli_bad.returncode)

    if failures:
        for failure in failures:
            print("FAIL " + failure)
        return 1
    print("ok: the fixture is the pinned log; the header is the schema (the answer survives the "
          "columns moving); a headerless file, a short row and a conn.log with no proto are each "
          "refused by name; the command line answers %s and exits 2 on a file that is not a Zeek log"
          % TECHNIQUE)
    return 0


if __name__ == "__main__":
    sys.exit(main())
