# netram

**A detection library's ATT&CK coverage, measured against MITRE's own detection model.**

Every technique in the ATT&CK enterprise bundle used to carry `x_mitre_data_sources`, the
list of telemetry it needs. That field is gone: **0 of 867** techniques in the bundle this
project pins still carry it. What replaced it is a graph, published edge by edge:

```
technique  <-detects-  detection strategy
                       x_mitre_analytic_refs -> analytic
                                                x_mitre_log_source_references[]
                                                  -> data component
                                                     x_mitre_log_sources[] -> "WinEventLog:Security"
```

netram walks that graph for every rule in the [SigmaHQ](https://github.com/SigmaHQ/sigma)
rule corpus and reports what the current model can and cannot support. A coverage map that
still reads `x_mitre_data_sources` is answering with a retired record; this one answers with
the graph that replaced it, and it prints how many techniques survive each hop.

**Live:** https://samrudh2006.github.io/netram/

## What it measures

- **The model's own silences.** 161 of 867 techniques have no detection strategy at all, and
  211 have no log source behind them. That is MITRE's model, not this tool's opinion, and it
  is the opposite direction from a coverage claim.
- **Where a tag has nothing behind it.** 312 rule-technique instances where the rule's own log
  source family does not appear in any log source MITRE names for the technique it is tagged
  with.
- **What the coverage costs to collect.** 396 distinct log sources across 143 families for the
  390 techniques the library tags.
- **The funnel, with every hop counted.** 3,163 rules, 2,818 tagged, 3,830 rule-technique
  instances, and then each edge down to 3,492 instances whose rule platform is a platform
  MITRE's analytics name for that technique. The 99 rules that fall out because their
  logsource product has no ATT&CK platform are counted and named, not silently dropped.

## Run it

```bash
python3 tools/pin.py        # reads the ATT&CK bundle + a Sigma clone, writes data/
python3 tools/measure.py    # writes results/measurement.json
python3 tools/engine_check.py   # diffs the Python engine against src/engine.js
python3 tools/facts.py      # regenerates FACTS.md from the measurement
python3 tools/stamp.py      # content-hashes every asset the page loads
python3 tools/build_info.py # writes build.json naming the build the page serves
```

`tools/pin.py` expects the raw bundle at `$ATTACK_JSON` (default `/tmp/dl/enterprise-attack.json`)
and a clone at `$SIGMA_DIR`. The bundle is the official
[attack-stix-data](https://github.com/mitre-attack/attack-stix-data) enterprise collection;
its sha256 is recorded in `data/attack.json` so a different snapshot cannot pass silently.

## The gap as a file: Sigma stubs

The page says where a technique's rules carry a log source family MITRE never names for
it. For 28 techniques that is every rule tagged with the technique, so the sentence is
"the gap is the library's". Those sentences are also files:

```bash
python3 netram.py T1543.001 --sigma     # one stub, to stdout
python3 netram.py --sigma --list        # the 28, and which of them Sigma can model
python3 netram.py --sigma --out stubs/  # write them all
python3 tools/sigma_check.py            # the committed stubs, checked and compiled
```

`stubs/` holds 21 of them: a Sigma rule whose logsource is a source MITRE names for the
technique and the corpus carries no rule in. The other 7 name only telemetry Sigma has no
logsource for (Internet Scan, Malware Repository, NSM:Flow), and the tool says so instead
of inventing one.

A stub is not a detection. Its selection is the technique's name as a keyword and its own
description says the fields are the analyst's to write; `level` is `low` for the same
reason. What it gets right is the logsource, spelled the way Sigma spells it, which is the
part a hand-written rule usually gets wrong.

**Two emitters, one shape.** [loghawk](https://github.com/Samrudh2006/loghawk) exports
Sigma from its findings (`loghawk/export.py`, `to_sigma`), and that shape is the reference
here: the same field order, `status: experimental`, uuid5 ids, `attack.tXXXX` tags.
`tools/sigma_check.py` holds loghawk's field list and fails when a stub stops matching it.
The two deliberate differences: the detection block is `keywords` rather than a selection
of event fields, because a stub has none, and `level` is always `low`. Change one emitter,
change the other.

The compile claim is not this repo's opinion: `sigma_check.py` runs
`sigma convert -t splunk` on every stub (and `-p splunk_windows` on the Windows ones, where
the query must then name `source="WinEventLog:...`). CI installs `sigma-cli` and runs it.

## Your own log: a Zeek capture

The page asks what MITRE names for a technique. A capture answers half of that with the
reader's own file:

```bash
python3 netram.py T1046 --capture datasets/zeek/conn.log
python3 netram.py T1046 --capture -           # the same, from a pipe
```

A Zeek log carries its schema in its header - `#separator`, `#fields`, `#types`, `#path` -
and `tools/capture.py` reads that header instead of counting columns, so a log whose
fields are in a different order answers the same. `-` is an unset cell and `(empty)` an
empty one; both are counted. A file with no header, a row with the wrong number of cells,
or a `conn.log` with no `proto` column is refused by name rather than guessed at.

The answer names the log, its field and row counts, and which of the sources MITRE names
for that technique the capture can feed - a `conn.log` feeds `zeek:conn`, `NSM:Flow` and
`NSM:Connections` and cannot feed `NSM:DNS`, however much the technique wants it.

One honest split: the fields, rows and counts come from the file; the table from a Zeek
log path to MITRE's source names is netram's, and the output says so. Where MITRE itself
names the log (`zeek:conn`, `zeek:dns`, `zeek:ssl`) there is no mapping involved at all.

`datasets/zeek/conn.log` is a real Zeek log - Zeek's own `btest` baseline - pinned by
sha256 and named in `datasets/zeek/README.md`. `tools/capture_check.py` verifies that pin,
then proves the header is the schema by reordering every column and requiring the same
answer, and refuses a headerless file, a short row and a `conn.log` with no `proto`.

## What this does not claim

- Not that a rule is wrong. A rule can detect real behaviour under a tag MITRE has no
  strategy for; the tag is the library's own statement, and netram measures the statement.
- Not MITRE's product-to-platform mapping. `tools/measure.py` carries a published table of
  Sigma logsource products to ATT&CK platforms; a product absent from it is counted as
  unmapped, never guessed.
- Not the whole SigmaHQ repository: the corpus is `rules/` at one commit, and every other
  directory in the clone is counted in FACTS.md and left out.
- Not the first tool to map rules to ATT&CK. The narrower claim is checkable: the field most
  maps read has been retired, and the count of unsupportable tags can be computed from the
  published sources with the commands in FACTS.md.

Every number on the page is written by `tools/measure.py` and rendered from
`results/measurement.json`; `FACTS.md` carries the same figures with the command that
reproduces each one, and `tools/facts.py --check` fails the build if the two drift apart.

ATT&CK is MITRE's work; the Sigma rules are the SigmaHQ contributors' work. This repository
carries a derived measurement of both, not their content.
