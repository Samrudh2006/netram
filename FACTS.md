# FACTS

Every figure on the page, with the command that reproduces it. Generated from
`results/measurement.json` by `tools/facts.py`; `tools/facts.py --check` fails when this
file and the measurement disagree, so the page and this page cannot drift apart.

## Sources, pinned

- ATT&CK bundle: `enterprise-attack.json`, 55674127 bytes, sha256 `3c1241303e9bac247574e1754c37cb0c21358b322fa95e6475c454c279b0a577`
- Sigma corpus: `SigmaHQ/sigma` at commit `7e5653f48a85fd2e12f79f2ead7451776e49dce0` (2026-12-22T20:39:32+05:45), scope `rules/ only`, 3163 files, 0 unparseable
- Files per directory in that clone: deprecated 174, other 1, rules 3163, rules-compliance 3, rules-dfir 0, rules-emerging-threats 475, rules-placeholder 25, rules-threat-hunting 141, unsupported 87.
- Measurement report sha256: `ff0cbd8fbd318389f4c6e043e6bd98b979682fda150db8919963d3ffe05b9211`

## Numbers

| figure | value | reproduce |
| --- | --- | --- |
| techniques in the pinned ATT&CK bundle | 867 | `python3 -c "import json;d=json.load(open('data/attack.json'));print(len(d['techniques']))"` |
| techniques still carrying the retired `x_mitre_data_sources` field | 0 | `python3 tools/pin.py   # prints the count; it reads the raw bundle's objects` |
| techniques with a detection strategy | 706 | `python3 -c "import json;d=json.load(open('data/attack.json'));print(sum(1 for t in d['techniques'].values() if t['strategies']))"` |
| techniques with no detection strategy at all | 161 | `python3 -c "import json;d=json.load(open('data/attack.json'));print(sum(1 for t in d['techniques'].values() if not t['strategies']))"` |
| techniques whose strategies name no log source | 211 | `python3 -c "import json;d=json.load(open('data/attack.json'));print(sum(1 for t in d['techniques'].values() if not t['components']))"` |
| detection strategies in the bundle | 708 | `python3 tools/pin.py` |
| analytics in the bundle | 1773 | `python3 tools/pin.py` |
| data components in the bundle | 109 | `python3 tools/pin.py` |
| Sigma rule files parsed | 3163 | `python3 tools/measure.py` |
| rules carrying an ATT&CK technique tag | 2818 | `python3 tools/measure.py` |
| rule-technique instances | 3830 | `python3 tools/measure.py` |
| distinct techniques the library tags | 390 | `python3 tools/measure.py` |
| instances whose technique has a log source | 3821 | `python3 tools/measure.py` |
| instances whose rule logsource maps to a platform | 3689 | `python3 tools/measure.py` |
| instances where that platform matches an analytic | 3492 | `python3 tools/measure.py` |
| tagged rules with an unmapped logsource product | 99 | `python3 tools/measure.py` |
| instances where the rule's log source family is absent from MITRE's | 312 | `python3 tools/measure.py` |
| distinct log sources the tagged techniques require | 396 | `python3 -c "import json;m=json.load(open('results/measurement.json'));print(m['collection_bill']['distinct_log_sources'])"` |
| log source families | 143 | `python3 tools/measure.py` |
| tagged rules at level high / medium / low / critical / informational | 1299 / 1180 / 252 / 65 / 22 | `python3 tools/measure.py` |
| rules using an aggregation form, in `rules/` | 0 | `grep -rln -E '\| *(count|sum|min|max|avg)\s*\(' rules | wc -l   # plus grep -rl 'timeframe:' rules | wc -l` |
| rules using a correlation section | 0 | `grep -rl '^correlation:' rules | wc -l` |

## What the two engines do

`tools/measure.py` computes every figure above in Python from `data/attack.json` and
`data/sigma.json`. `src/engine.js` recomputes the same fields in JavaScript from the same
files. `tools/engine_check.py` diffs them field by field and exits non-zero on any
disagreement; CI runs it, so a number cannot exist in one engine only.

## Not claimed

- Not a claim that a rule is wrong. A rule can detect real behaviour under a tag MITRE has
  no strategy for; the tag is the library's own statement and netram measures the statement.
- Not MITRE's own product-to-platform mapping. `tools/measure.py` carries a published table;
  a product absent from it is counted as unmapped, never guessed.
- Not the whole SigmaHQ repository. The corpus is `rules/` at one commit; every other
  directory in the clone is counted above and left out of the measurement.
