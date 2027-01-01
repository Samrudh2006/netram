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

/* ---- Use now: a technique, or a rule you paste --------------------------------
 * The answer is read from one shard of data/ask/, which tools/ask_index.py writes from
 * data/attack.json and data/sigma.json. Nothing is joined here: a second join in this
 * file would be a third engine, and tools/ask_check.py recomputes every row from the two
 * data files instead. No server, no account, no key: a static file on this site.
 */
(function () {
  "use strict";
  var form = document.getElementById("ask-form");
  if (!form) return;
  var input = document.getElementById("ask-input");
  var button = document.getElementById("ask-go");
  var statusEl = document.getElementById("ask-status");
  var out = document.getElementById("ask-out");
  var DIR = "data/ask/";
  var TIMEOUT = 8000;
  var META = null, SHARDS = {}, VERSION = null, LAST = null;

  var PRODUCT_PLATFORMS = {
    windows: ["Windows"], linux: ["Linux"], macos: ["macOS"],
    azure: ["IaaS", "Identity Provider", "Office Suite", "SaaS", "Office 365"],
    aws: ["IaaS", "Identity Provider"], gcp: ["IaaS", "Identity Provider"],
    m365: ["Office Suite", "Office 365", "Identity Provider", "SaaS"],
    okta: ["Identity Provider"], onelogin: ["Identity Provider"],
    zeek: ["Network Devices"], cisco: ["Network Devices"], fortigate: ["Network Devices"],
    huawei: ["Network Devices"], juniper: ["Network Devices"], rpc_firewall: ["Network Devices"],
    kubernetes: ["Containers"], github: ["SaaS"], bitbucket: ["SaaS"]
  };
  var FAMILY_OF_PRODUCT = {
    windows: "WinEventLog", linux: "linux", macos: "macOS", aws: "AWS", azure: "Azure",
    gcp: "GCP", m365: "M365", okta: "Okta", zeek: "zeek", kubernetes: "Kubernetes"
  };

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"]/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c];
    });
  }
  function fmt(n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ","); }
  function say(msg, bad) {
    statusEl.textContent = msg;
    if (bad) statusEl.classList.add("bad"); else statusEl.classList.remove("bad");
  }
  function lsName(p, c) {
    var bits = [];
    if (p) bits.push(p);
    if (c) bits.push(c);
    return bits.length ? bits.join(" / ") : "(no product, no category)";
  }

  // Eight seconds and then an answer: a blocked connection, an offline device or a proxy
  // in the way is the usual cause of a fetch that never settles, and a box that spins
  // forever is the one outcome that tells a reader nothing.
  function getJSON(path) {
    var ctl = window.AbortController ? new window.AbortController() : null;
    var timer = ctl ? window.setTimeout(function () { ctl.abort(); }, TIMEOUT) : null;
    var opts = { cache: "no-store" };
    if (ctl) opts.signal = ctl.signal;
    return fetch(path, opts).then(function (r) {
      if (timer) window.clearTimeout(timer);
      if (r.status === 404) return null;
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r.json();
    }, function (e) {
      if (timer) window.clearTimeout(timer);
      if (e && e.name === "AbortError") throw new Error("no answer in " + (TIMEOUT / 1000) + " seconds");
      throw new Error((e && e.message) || "the request failed");
    });
  }
  function buildVersion() {
    if (!VERSION) {
      VERSION = getJSON("build.json?cb=" + Date.now())
        .then(function (b) { return String((b && (b.short || b.commit)) || "").slice(0, 7); })
        .catch(function () { return ""; });
    }
    return VERSION;
  }
  function getMeta() {
    if (META) return Promise.resolve(META);
    return buildVersion().then(function (v) {
      return getJSON(DIR + "techniques.json" + (v ? "?v=" + v : "")).then(function (m) {
        if (!m || !m.techniques) throw new Error("techniques.json is not on this site");
        META = m;
        return m;
      });
    });
  }
  function getShard(tech, m) {
    var entry = m.techniques[tech];
    if (!entry) return Promise.resolve(null);
    if (SHARDS[entry.shard]) return Promise.resolve(SHARDS[entry.shard]);
    return buildVersion().then(function (v) {
      return getJSON(DIR + entry.shard + ".json" + (v ? "?v=" + v : "")).then(function (d) {
        if (!d || !d.techniques) throw new Error("the " + entry.shard + " shard is not on this site");
        SHARDS[entry.shard] = d.techniques;
        return d.techniques;
      });
    });
  }

  function unquote(v) {
    var t = String(v).trim();
    if (t.length >= 2 && t.charAt(0) === t.charAt(t.length - 1) && /["']/.test(t.charAt(0))) {
      return t.slice(1, -1);
    }
    return t;
  }
  function stripComment(v) {
    var quote = null;
    for (var i = 0; i < v.length; i++) {
      var ch = v.charAt(i);
      if (quote) { if (ch === quote) quote = null; }
      else if (ch === '"' || ch === "'") quote = ch;
      else if (ch === "#" && (i === 0 || /[ \t]/.test(v.charAt(i - 1)))) return v.slice(0, i).replace(/\s+$/, "");
    }
    return v;
  }
  function addTags(into, text) {
    var re = /attack\.(t\d{4}(?:\.\d{3})?)\b/gi, m;
    while ((m = re.exec(text))) {
      var t = m[1].toUpperCase();
      if (into.techniques.indexOf(t) === -1) into.techniques.push(t);
    }
  }
  function parseRule(text) {
    var rule = { title: null, level: null, product: null, category: null, techniques: [] };
    var block = null;
    String(text).split(/\r?\n/).forEach(function (raw) {
      var line = raw.replace(/\s+$/, "");
      if (!line || /^\s*#/.test(line)) return;
      var top = /^([A-Za-z_]+):\s*(.*)$/.exec(line);
      if (top) {
        var key = top[1].toLowerCase(), value = stripComment(top[2].trim());
        block = value === "" ? key : null;
        if (key === "title" && value) rule.title = unquote(value);
        else if (key === "level" && value) rule.level = unquote(value).toLowerCase();
        else if (key === "tags" && value.charAt(0) === "[") addTags(rule, value);
        return;
      }
      if (block === "logsource") {
        var m = /^\s+([A-Za-z_]+):\s*(.+)$/.exec(line);
        if (m && (m[1].toLowerCase() === "product" || m[1].toLowerCase() === "category")) {
          rule[m[1].toLowerCase()] = unquote(stripComment(m[2]));
        }
      } else if (block === "tags") {
        var t = /^\s*-\s*(.+)$/.exec(line);
        if (t) addTags(rule, t[1]);
      }
    });
    return rule;
  }
  function asTechnique(text) {
    var m = /^[Tt]?(\d{4}(?:\.\d{3})?)$/.exec(String(text).trim());
    return m ? ("T" + m[1]).toUpperCase() : null;
  }
  function distance(a, b) {
    var prev = [], i, j;
    for (j = 0; j <= b.length; j++) prev[j] = j;
    for (i = 1; i <= a.length; i++) {
      var cur = [i];
      for (j = 1; j <= b.length; j++) {
        cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a.charAt(i - 1) === b.charAt(j - 1) ? 0 : 1));
      }
      prev = cur;
    }
    return prev[b.length];
  }
  function nearTechniques(tech, m, limit) {
    var pool = Object.keys(m.techniques).concat(Object.keys(m.model || {}));
    var seen = {}, scored = [];
    pool.forEach(function (k) {
      if (seen[k]) return;
      seen[k] = 1;
      var d = distance(tech, k);
      var family = k.slice(0, 5) === tech.slice(0, 5) ? -1 : 0;
      if (d <= 2 || family < 0) scored.push([d + family, k]);
    });
    scored.sort(function (a, b) { return a[0] - b[0] || (a[1] < b[1] ? -1 : 1); });
    return scored.slice(0, limit || 5).map(function (p) { return p[1]; });
  }

  function modelLine(v) {
    if (!v.strategies) {
      return "MITRE's model carries no detection strategy for this technique, so no rule can be validated against it";
    }
    var bits = [v.strategies + " detection strateg" + (v.strategies === 1 ? "y" : "ies")];
    if (v.components) bits.push(v.components + " data component" + (v.components === 1 ? "" : "s"));
    if (v.platforms && v.platforms.length) bits.push("platforms " + v.platforms.join(", "));
    return "MITRE's model: " + bits.join(", ");
  }
  function sourcesLine(v) {
    if (!v.log_sources.length) return "the model names no log source for it";
    var head = v.log_sources.slice(0, 6).join(", ");
    var more = v.log_sources.length <= 6 ? "" : " and " + (v.log_sources.length - 6) + " more";
    return v.log_sources.length + " log source" + (v.log_sources.length === 1 ? "" : "s") +
      " named: " + head + more;
  }
  function membersTable(v) {
    var cap = 60;
    var rows = v.rules.slice(0, cap);
    var html = '<div class="tablewrap"><table class="ask-table"><thead><tr><th>level</th><th>rule</th>' +
      '<th>product</th><th>path</th></tr></thead><tbody>';
    rows.forEach(function (r) {
      var tag = r[5] ? ' <span class="tag">family miss</span>' : "";
      html += "<tr><td class=\"mono\">" + esc(r[4]) + "</td><td>" + esc(r[1] || "(untitled)") + tag +
        '<span class="ask-path">' + esc(r[0]) + "</span></td><td class=\"mono\">" + esc(r[2] || "(none)") +
        '</td><td class="mono">' + esc(r[0]) + "</td></tr>";
    });
    html += "</tbody></table></div>";
    if (v.rules.length > rows.length) {
      html += '<p class="note">Showing ' + rows.length + " of " + fmt(v.rules.length) +
        " rules in this group. The CSV and the markdown carry all of them.</p>";
    }
    return html;
  }
  function sourceLine(c) {
    return '<p class="ask-source">source: attack-stix-data enterprise sha256 <b title="' +
      esc(c.attack.sha256) + '">' + esc(c.attack.sha256.slice(0, 16)) + "…</b> (" + fmt(c.attack.objects) +
      " objects), and " + esc((c.sigma && c.sigma.commit) || "").slice(0, 7) + " of SigmaHQ/sigma, manifest <b>" +
      esc(((c.sigma && c.sigma.manifest_sha256) || "").slice(0, 16)) + "…</b>.</p>";
  }
  function actionBar(name) {
    return '<p class="ask-actions"><button type="button" class="ask-btn" data-act="md">Copy as markdown</button>' +
      '<button type="button" class="ask-btn" data-act="csv">Download CSV</button>' +
      '<span class="ask-act-note" id="ask-act-note">' + esc(name) + "</span></p>";
  }

  function renderTechnique(a) {
    var v = a.model;
    var misses = v.rules.filter(function (r) { return r[5]; }).length;
    var matched = v.rules.filter(function (r) { return r[6] === true; }).length;
    var unmapped = v.rules.filter(function (r) { return r[6] === null; }).length;
    var html = '<div class="ask-card"><h3>' + esc(a.technique) +
      (v.name ? " <span class=\"ask-sub\">" + esc(v.name) + " · " + esc(v.tactic || "no tactic") + "</span>" : "") +
      "</h3>" +
      '<p class="ask-facts">' + esc(modelLine(v)) + "</p>" +
      '<p class="ask-facts">' + esc(sourcesLine(v)) + "</p>";
    if (v.rules.length) {
      html += '<p class="ask-facts">the corpus tags <b>' + fmt(v.rules.length) + "</b> rule" +
        (v.rules.length === 1 ? "" : "s") + " with it: " + fmt(matched) + " whose product's platform MITRE's " +
        "analytics name, " + fmt(v.rules.length - matched - unmapped) + " whose does not, " + fmt(unmapped) +
        " from a product with no platform mapping</p>";
      html += misses
        ? '<p class="ask-facts bad"><b>' + fmt(misses) + "</b> of them carry a logsource family MITRE never names " +
          "for it: the tag has nothing behind it in that telemetry</p>"
        : '<p class="ask-facts">every one of them stays inside a log source MITRE names for it</p>';
      html += membersTable(v);
    } else {
      html += '<p class="ask-facts">the corpus carries no rule tagged with this technique.</p>';
    }
    html += sourceLine(a.meta.corpus) + actionBar("netram-" + a.technique) + "</div>";
    out.innerHTML = html;
    LAST = a;
    say(fmt(v.rules.length) + " rule" + (v.rules.length === 1 ? "" : "s") + " tagged " + a.technique +
      (misses ? ", " + fmt(misses) + " family miss" + (misses === 1 ? "" : "es") : ""));
  }

  function renderRule(a) {
    var rule = a.rule;
    var platforms = PRODUCT_PLATFORMS[(rule.product || "").toLowerCase()] || null;
    var html = '<div class="ask-card"><h3>your rule: ' + esc(rule.title || "(untitled)") +
      ' <span class="ask-sub">level ' + esc(rule.level || "not stated") + " · " +
      esc(lsName(rule.product, rule.category)) + "</span></h3>" +
      '<p class="ask-facts">platform: ' + esc(platforms ? platforms.join(", ")
        : "no ATT&CK platform is mapped to this product, so the platform hop cannot be decided for it") + "</p>";
    if (!rule.techniques.length) {
      html += '<p class="ask-facts">This rule carries no <code>attack.tXXXX</code> tag, so there is no technique ' +
        "to check the model against. " + fmt(a.meta.totals.rules_tagged) + " of the corpus's " +
        fmt(a.meta.totals.rules) + " rules carry one.</p>";
      out.innerHTML = html + sourceLine(a.meta.corpus) + "</div>";
      LAST = null;
      say("no technique tag, so nothing to check");
      return;
    }
    var answered = 0, missed = 0;
    a.answers.forEach(function (ans) {
      if (!ans.model) {
        html += '<div class="ask-group"><h4>' + esc(ans.technique) + '</h4><p class="ask-facts">the corpus in this ' +
          "index carries no rule for this technique</p></div>";
        return;
      }
      var v = ans.model;
      answered++;
      var fam = FAMILY_OF_PRODUCT[(rule.product || "").toLowerCase()];
      var famHit = fam && v.log_sources.length ? v.log_sources.some(function (s) { return s.indexOf(fam) === 0; }) : null;
      if (famHit === false) missed++;
      html += '<div class="ask-group"><h4>' + esc(ans.technique) + (v.name ? " · " + esc(v.name) : "") + "</h4>" +
        '<p class="ask-facts">' + esc(modelLine(v)) + "</p>" +
        '<p class="ask-facts">' + esc(sourcesLine(v)) + "</p>";
      if (platforms && v.platforms.length) {
        var overlap = platforms.filter(function (p) { return v.platforms.indexOf(p) >= 0; });
        html += '<p class="ask-facts">your product\'s platform ' + esc(platforms.join(", ")) + " " +
          (overlap.length ? "appears" : "does not appear") + " among the platforms MITRE's analytics name (" +
          esc(v.platforms.join(", ")) + ")</p>";
      }
      if (famHit === true) {
        html += '<p class="ask-facts">your logsource family ' + esc(fam) + " is one MITRE names for it</p>";
      } else if (famHit === false) {
        html += '<p class="ask-facts bad">your logsource family <b>' + esc(fam) + "</b> appears in none of the " +
          fmt(v.log_sources.length) + " log sources MITRE names for it: the tag has nothing behind it in this " +
          "telemetry</p>";
      }
      html += "</div>";
    });
    html += sourceLine(a.meta.corpus);
    if (answered) html += actionBar("netram-rule");
    html += "</div>";
    out.innerHTML = html;
    LAST = answered ? a : null;
    say((rule.techniques.length === 1 ? "1 technique" : rule.techniques.length + " techniques") + ", " +
      answered + " checked against the model" + (missed ? ", " + missed + " family miss" + (missed === 1 ? "" : "es") : ""));
  }

  function renderMissing(a) {
    var known = (a.meta.model || {})[a.technique];
    // Never suggest the id that was just asked about: it is in the model, it simply has no rule.
    var near = nearTechniques(a.technique, a.meta, 6).filter(function (t) { return t !== a.technique; }).slice(0, 5);
    out.innerHTML = '<div class="ask-card none"><h3>' + esc(a.technique) +
      (known && known.name ? " <span class=\"ask-sub\">" + esc(known.name) + "</span>" : "") + "</h3>" +
      '<p class="ask-facts">the corpus carries no rule tagged with this technique.</p>' +
      (known
        ? (known.strategies
          ? '<p class="ask-facts">MITRE\'s model does carry <b>' + known.strategies + "</b> detection strateg" +
            (known.strategies === 1 ? "y" : "ies") + " for it, so the gap is the library's, not the model's.</p>"
          : '<p class="ask-facts">MITRE\'s model carries no detection strategy for it either, so there is nothing ' +
            "here to validate a rule against.</p>")
        : '<p class="ask-facts">It is not one of the ' + fmt(a.meta.totals.techniques_in_model) +
          " techniques in the pinned bundle either.</p>") +
      (near.length ? '<p class="ask-suggest">Did you mean: ' + near.map(function (n) {
        return '<button type="button" class="ask-chip" data-technique="' + esc(n) + '">' + esc(n) + "</button>";
      }).join(" ") + "</p>" : "") + sourceLine(a.meta.corpus) + "</div>";
    LAST = null;
    say("no rule tagged " + a.technique);
  }

  function renderNotARule(text) {
    out.innerHTML = '<div class="ask-card none"><h3>that is neither a technique id nor a rule</h3>' +
      "<p>" + esc(String(text).slice(0, 60)) + (String(text).length > 60 ? "…" : "") +
      " has none of title, level, logsource or tags, so there is nothing to check.</p>" +
      "<p>A technique looks like <b>T1059.001</b>. A rule is the text of a Sigma rule, starting with a " +
      "<code>title:</code> line. <code>python3 netram.py --techniques</code> lists the ones the corpus tags.</p></div>";
    LAST = null;
    say("nothing to check", true);
  }

  function renderFailure(err) {
    out.innerHTML = '<div class="ask-card none"><h3>the index did not load</h3>' +
      "<p>" + esc(err.message) + ". This check reads one static file from this site, so a blocked connection, an " +
      "offline device or a proxy in the way is the usual cause. Nothing was sent anywhere: there is no server " +
      "behind this box.</p><p>Try again, or use the command line, which reads the same index: " +
      "<code>python3 netram.py " + esc((input.value || "T1059.001").split(/\s/)[0].slice(0, 20)) + "</code></p></div>";
    LAST = null;
    say("the index did not load", true);
  }

  function ask() {
    var raw = String(input.value || "").trim();
    if (!raw) {
      say("type a technique id or paste a rule first", true);
      input.focus();
      return;
    }
    button.disabled = true;
    out.innerHTML = "";
    say("reading the index…");
    var tech = asTechnique(raw);
    var looksRule = /\n/.test(raw) || /^\s*(title|logsource|detection|tags|level)\s*:/m.test(raw);
    var work;
    if (tech) {
      work = getMeta().then(function (m) {
        if (!m.techniques[tech]) return { kind: "missing", technique: tech, meta: m };
        return getShard(tech, m).then(function (techs) {
          return { kind: "technique", technique: tech, model: (techs && techs[tech]) || null, meta: m };
        });
      });
    } else if (looksRule) {
      var rule = parseRule(raw);
      if (!rule.title && !rule.level && !rule.product && !rule.category && !rule.techniques.length) {
        renderNotARule(raw);
        button.disabled = false;
        return;
      }
      work = getMeta().then(function (m) {
        var wanted = rule.techniques.slice();
        return Promise.all(wanted.map(function (t) { return getShard(t, m); })).then(function (shards) {
          return {
            kind: "rule", rule: rule, meta: m,
            answers: wanted.map(function (t, i) {
              return { technique: t, model: (shards[i] && shards[i][t]) || null };
            })
          };
        });
      });
    } else {
      renderNotARule(raw);
      button.disabled = false;
      return;
    }
    work.then(function (a) {
      if (a.kind === "technique") {
        if (!a.model) { renderMissing(a); return; }
        renderTechnique(a);
      } else if (a.kind === "rule") renderRule(a);
      else renderMissing(a);
    }).catch(renderFailure).then(function () { button.disabled = false; });
  }

  function markdownFor(a) {
    var lines = [], c = a.meta.corpus;
    if (a.kind === "technique") {
      var v = a.model;
      lines.push("## " + a.technique + (v.name ? " (" + v.name + ")" : ""));
      lines.push("", modelLine(v), "", sourcesLine(v), "", "| level | rule | product | path |",
        "| --- | --- | --- | --- |");
      v.rules.forEach(function (r) {
        lines.push("| " + r[4] + " | " + (r[1] || "") + (r[5] ? " (family miss)" : "") + " | " + (r[2] || "") +
          " | `" + r[0] + "` |");
      });
    } else {
      lines.push("## " + (a.rule.title || "(untitled rule)"), "",
        "logsource " + lsName(a.rule.product, a.rule.category) + ", level " + (a.rule.level || "(none)"));
      a.answers.forEach(function (ans) {
        if (!ans.model) return;
        lines.push("", "**" + ans.technique + "** - " + modelLine(ans.model), "", sourcesLine(ans.model));
      });
    }
    lines.push("", "Source: attack-stix-data enterprise sha256 `" + c.attack.sha256 + "`; SigmaHQ/sigma @ `" +
      ((c.sigma && c.sigma.commit) || "") + "` manifest `" + ((c.sigma && c.sigma.manifest_sha256) || "") + "`.");
    return lines.join("\n") + "\n";
  }
  function csvFor(a) {
    var rows = [["technique", "level", "product", "category", "title", "path", "family", "platform"]];
    function push(tech, v) {
      v.rules.forEach(function (r) {
        rows.push([tech, r[4] || "", r[2] || "", r[3] || "", r[1] || "", r[0],
          r[5] ? "family-miss" : "", r[6] === true ? "platform-match" : (r[6] === false ? "platform-miss" : "unmapped")]);
      });
    }
    if (a.kind === "technique") push(a.technique, a.model);
    else a.answers.forEach(function (ans) { if (ans.model) push(ans.technique, ans.model); });
    return rows.map(function (r) {
      return r.map(function (x) { return /[",\n]/.test(x) ? '"' + String(x).replace(/"/g, '""') + '"' : x; }).join(",");
    }).join("\n") + "\n";
  }
  function download(name, text, mime) {
    var blob = new Blob([text], { type: mime });
    var url = URL.createObjectURL(blob);
    var link = document.createElement("a");
    link.href = url;
    link.download = name;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
  }
  function note(msg) {
    var n = document.getElementById("ask-act-note");
    if (n) n.textContent = msg;
  }

  out.addEventListener("click", function (e) {
    var chip = e.target.closest ? e.target.closest("button[data-technique]") : null;
    if (chip) {
      input.value = chip.getAttribute("data-technique");
      ask();
      return;
    }
    var b = e.target.closest ? e.target.closest("button[data-act]") : null;
    if (!b || !LAST) return;
    var name = LAST.kind === "technique" ? LAST.technique : "rule";
    if (b.getAttribute("data-act") === "md") {
      var text = markdownFor(LAST);
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(function () { note("copied " + text.length + " characters"); },
          function () { download("netram-" + name + ".md", text, "text/markdown"); note("no clipboard here, so it downloaded netram-" + name + ".md"); });
      } else {
        download("netram-" + name + ".md", text, "text/markdown");
        note("downloaded as markdown");
      }
    } else {
      download("netram-" + name + ".csv", csvFor(LAST), "text/csv");
      note("downloaded netram-" + name + ".csv");
    }
  });

  form.addEventListener("submit", function (e) { e.preventDefault(); ask(); });
  input.addEventListener("keydown", function (e) {
    if (e.key === "Enter" && !e.shiftKey && String(input.value).indexOf("\n") === -1) { e.preventDefault(); ask(); }
  });
  input.addEventListener("input", function () {
    input.style.height = "auto";
    input.style.height = Math.min(260, Math.max(44, input.scrollHeight)) + "px";
  });
  input.addEventListener("focus", function () { getMeta().catch(function () {}); }, { once: true });
})();
