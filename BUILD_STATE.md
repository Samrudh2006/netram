# netram build state

Day 8 tool. Repo created empty: https://github.com/Samrudh2006/netram (public, no README, no Copilot branch).

## What is pinned and measured (done)

- `tools/pin.py` reads two published sources and writes `data/`:
  - `enterprise-attack.json` (official ATT&CK enterprise STIX bundle), 55,674,127 bytes,
    sha256 recorded in `data/attack.json` -> `source.sha256`. 867 techniques, 708 detection
    strategies, 1,773 analytics, 109 data components, 38 data sources.
  - `SigmaHQ/sigma` at commit `7e5653f48a85fd2e12f79f2ead7451776e49dce0`, `rules/` only,
    3,163 rule files, 0 unparseable.
- **The premise, measured:** 0 of the 867 `attack-pattern` objects carry `x_mitre_data_sources`.
  The field was retired; the replacement is a graph of edges MITRE publishes:
  technique <-`detects`- detection strategy -`x_mitre_analytic_refs`-> analytic
  -`x_mitre_log_source_references[].x_mitre_data_component_ref`-> data component
  -`x_mitre_log_sources[]`-> named log source (e.g. `WinEventLog:Security`, `auditd:SYSCALL`).
- `tools/measure.py` writes `results/measurement.json`. Current funnel:
  rules parsed 3163 -> tagged 2818 -> instances 3830 -> distinct techniques 390 ->
  instances whose technique has a strategy 3830 -> with a log source 3821 ->
  with a Sigma product mapped to an ATT&CK platform 3689 -> platform match 3492.
  99 tagged rules have a logsource product with no ATT&CK platform counterpart.
- Catalog: 706/867 techniques have a strategy; 161 have none; 211 have no data component;
  6 of the 390 tagged techniques have no log source (T1586.003, T1590, T1590.001,
  T1590.002, T1591.004, T1593.003).
- Collection bill: 396 distinct log source names, 143 families, for the 390 tagged
  techniques. Top: linux:syslog, auditd:SYSCALL, macos:unifiedlog, WinEventLog:Security,
  esxi:vmkernel.
- Levels of tagged rules: high 1299, medium 1180, low 252, critical 65, informational 22.
- Aggregation: 0 of 3,163 rules in `rules/` use a `timeframe:` key or a `| count(` pipe.
  The pipe form appears only under `unsupported/` (9 files), outside the corpus scope.
  Correlation section: 0. (Parent's number said one aggregation rule; measured 0 in `rules/`.)

## What is not done

- `src/engine.js` (browser twin of measure.py), `index.html`, `app.js`, `FACTS.md`, `README.md`,
  `tools/stamp.py`, `tools/build_info.py`, CI workflow, Pages.
- The page must publish the FUNNEL (every hop with its count), not just an endpoint.
- Palette: dark slate + one green accent, dense table layout (avadhi = paper/ink/amber,
  chhanni = pale lilac/plum/wine; neither may be reused).
- Token: "netram deploy" was created once at 09:38 with the right scope (Contents RW,
  Pages RW, 90 days, only Samrudh2006/netram) but the value was lost because the form
  submit bypassed GitHub's success page, so it was DELETED at 09:39. No netram token
  exists now. Next attempt must use the visible "Generate token" button's own flow and
  capture the value from the success page (`github_pat_` in body) before navigating away.

## UI notes that cost time (use next run)

- The fine-grained token form's repo picker is a toggle: clicking the same option twice
  deselects. Click once, verify "Selected 1 repository", then stop.
- The permissions dialog needs one trusted click per option; the AX tree shows options as
  `option "Contents"` etc. Access level is a menu: click the `Access:Read-only` button,
  then the `Read and write` menuitem.
- `form.submit()` creates the token but loses the value. Do not use it again.
