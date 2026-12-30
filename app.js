// Everything on the page comes from results/measurement.json. No number is typed
// here; if the file changes, the page changes. FACTS.md carries the same figures
// with the command that reproduces each one.
(function () {
  "use strict";
  var el = function (id) { return document.getElementById(id); };
  var fmt = function (n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ","); };
  var pct = function (part, whole) {
    if (!whole) return "0.0%";
    return ((part / whole) * 100).toFixed(1) + "%";
  };
  var esc = function (s) {
    return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c];
    });
  };

  function row(label, value, total, sub) {
    var w = total ? Math.max(0.4, (value / total) * 100) : 0;
    return "<div class='row'><div class='k'>" + esc(label) + "</div>" +
      "<div class='bar'><i style='width:" + w.toFixed(2) + "%'></i></div>" +
      "<div class='v'>" + fmt(value) + "</div>" +
      (sub ? "<div class='sub'>" + esc(sub) + "</div>" : "") + "</div>";
  }

  function render(m) {
    var f = m.funnel, c = m.catalog, b = m.collection_bill, s = m.sources;

    el("retired-line").textContent =
      "In the bundle this page measured, " + fmt(c.techniques_carrying_retired_field) +
      " of " + fmt(c.techniques) + " techniques still carry it.";

    el("n-no-strategy").textContent = fmt(c.without_strategy);
    el("n-techniques").textContent = fmt(c.techniques);
    el("n-no-component").textContent = fmt(c.without_component);

    // Each hop shows its own loss, not just its standing: a bar drawn 0-based
    // against the corpus makes every early hop look full, which hides the drop
    // the funnel exists to show.
    var hops = [
      ["rules parsed from rules/", f.rules_parsed,
        s.sigma.dir + " @ " + String(s.sigma.commit).slice(0, 7)],
      ["rules carrying an ATT&CK technique tag", f.rules_tagged,
        pct(f.rules_tagged, f.rules_parsed) + " of the corpus states which technique it detects"],
      ["rule-technique instances", f.rule_technique_instances,
        "one rule can carry several tags; " + fmt(f.distinct_techniques) + " distinct techniques are named"],
      ["instances whose technique has a detection strategy", f.instances_with_strategy,
        "MITRE publishes a strategy for every technique this library tags"],
      ["… whose technique has a log source", f.instances_with_log_source,
        "the technique's strategies name no log source for the rest"],
      ["… whose rule logsource maps to a platform", f.instances_mapped_logsource,
        f.rules_unmapped_logsource + " rules have a logsource product with no ATT&CK platform in the published table"],
      ["… where that platform matches an analytic", f.instances_platform_match,
        "the telemetry the rule runs on is the telemetry MITRE's analytics name"]
    ];
    el("funnel-rows").innerHTML = hops.map(function (h, i) {
      var delta = "";
      if (i > 0) {
        var d = h[1] - hops[i - 1][1];
        delta = (d < 0 ? "\u2212" + fmt(-d) + " here" : "+" + fmt(d) + " here") +
          " (" + pct(h[1], hops[i - 1][1]) + " of the hop above) · ";
      }
      return row(h[0], h[1], hops[0][1], delta + h[2]);
    }).join("");

    el("funnel-note").textContent =
      "The two hops that lose the most are not errors in the walk: they are " +
      f.rules_unmapped_logsource + " rules whose product (an application log, a honeypot) has no ATT&CK platform " +
      "counterpart, and " + (f.rule_technique_instances - f.instances_platform_match) +
      " instances where the rule's platform is not among the analytic's platforms for that technique.";

    el("bill-count").textContent = fmt(b.distinct_log_sources);
    el("bill-families").textContent = fmt(Object.keys(b.families).length);
    var topMax = b.top.length ? b.top[0].techniques : 1;
    el("bill-rows").innerHTML = b.top.map(function (t) {
      return row(t.log_source, t.techniques, topMax, t.techniques + " tagged techniques name this log source");
    }).join("");

    el("no-log-source-line").textContent = m.gaps.tagged_without_component.length
      ? "Of the " + fmt(f.distinct_techniques) + " techniques this library tags, " +
        m.gaps.tagged_without_component.length + " have a detection strategy but no log source at all (" +
        m.gaps.tagged_without_component.join(", ") + "), so a rule tagged to them cannot be checked against the model."
      : "";
    el("levels-line").textContent =
      "Rules by level: high " + fmt(m.levels.high || 0) + ", medium " + fmt(m.levels.medium || 0) +
      ", low " + fmt(m.levels.low || 0) + ", critical " + fmt(m.levels.critical || 0) +
      ", informational " + fmt(m.levels.informational || 0) + ", unset " + fmt(m.levels.unset || 0) +
      ". Aggregation forms: " + fmt(m.aggregation_rules) + ". Correlation blocks: " + fmt(m.correlation_rules) + ".";
    el("family-miss-count").textContent = fmt(f.instances_family_miss) + " instances in this corpus.";
    el("miss-table").querySelector("tbody").innerHTML = m.gaps.family_miss_examples.map(function (g) {
      return "<tr><td>" + esc(g.rule) + "<div class='note'>" + esc(g.path) + "</div></td>" +
        "<td class='mono'>" + esc(g.product || "(none)") + "</td>" +
        "<td class='mono'>" + esc(g.technique) + "</td>" +
        "<td class='mono'>" + g.log_sources.map(esc).join("<br>") + "</td></tr>";
    }).join("");

    var tactics = Object.keys(m.by_tactic).map(function (k) { return [k, m.by_tactic[k]]; })
      .sort(function (a, b2) { return b2[1].no_strategy - a[1].no_strategy || (a[0] < b2[0] ? -1 : 1); });
    el("tactic-table").querySelector("tbody").innerHTML = tactics.map(function (p) {
      return "<tr><td class='mono'>" + esc(p[0]) + "</td><td class='mono'>" + fmt(p[1].techniques) +
        "</td><td class='mono'>" + fmt(p[1].no_strategy) + "</td><td class='mono'>" +
        pct(p[1].no_strategy, p[1].techniques) + "</td></tr>";
    }).join("");

    var rows = [
      ["ATT&CK bundle", s.attack.file + " · " + fmt(s.attack.bytes) + " bytes"],
      ["bundle sha256", s.attack.sha256],
      ["bundle contents", fmt(s.attack.strategies) + " detection strategies, " + fmt(s.attack.analytics) +
        " analytics, " + fmt(s.attack.components) + " data components, " + fmt(s.attack.data_sources) + " data sources"],
      ["Sigma corpus", s.sigma.dir + " @ " + s.sigma.commit + " (" + (s.sigma.commit_date || "") + ")"],
      ["corpus scope", s.sigma.scope + " · " + fmt(s.sigma.rule_files) + " files · " + fmt(s.sigma_rules_skipped) + " unparseable"],
      ["measurement report", m.report_sha256]
    ];
    el("source-list").innerHTML = rows.map(function (r) {
      return "<dt>" + esc(r[0]) + "</dt><dd>" + esc(r[1]) + "</dd>";
    }).join("");

    el("foot").textContent = "netram · a Sigma rule library measured against MITRE ATT&CK's detection-strategy graph · " +
      "every figure computed from the pinned sources above · MITRE ATT&CK and SigmaHQ/sigma are their owners' work";
  }

  function boot() {
    fetch("results/measurement.json")
      .then(function (r) { if (!r.ok) throw new Error("measurement.json " + r.status); return r.json(); })
      .then(function (m) {
        render(m);
        // Pages caches build.json by URL, so a returning visitor can read last
        // deploy's build line. A cache-buster makes the line name the build the
        // visitor is actually looking at.
        return fetch("build.json?t=" + Date.now()).then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; });
      })
      .then(function (b) {
        if (!b) return;
        var meta = document.querySelector('meta[name="build"]');
        if (meta) meta.setAttribute("content", b.short);
        el("build-line").textContent = "build " + b.short + " generated " + b.generated + ", " +
          Object.keys(b.files || {}).length + " files hashed.";
      })
      .catch(function (e) {
        el("funnel-rows").innerHTML = "<p class='note'>could not load results/measurement.json: " + esc(e.message) + "</p>";
      });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})();
