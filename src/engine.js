// The second engine. tools/measure.py computes every published number in Python;
// this file computes the same numbers in JavaScript from the same two pinned
// files, so that a reader does not have to trust one implementation.
// tools/engine_check.py runs both and diffs them field by field.
"use strict";

var fs = require("fs");
var path = require("path");

var ROOT = path.join(__dirname, "..");

// Sigma logsource product -> the ATT&CK platforms that telemetry can cover.
// Same table as tools/measure.py. A product absent here is counted as unmapped
// and excluded from the platform hop rather than guessed at.
var PRODUCT_PLATFORMS = {
  windows: ["Windows"],
  linux: ["Linux"],
  macos: ["macOS"],
  azure: ["IaaS", "Identity Provider", "Office Suite", "SaaS", "Office 365"],
  aws: ["IaaS", "Identity Provider"],
  gcp: ["IaaS", "Identity Provider"],
  m365: ["Office Suite", "Office 365", "Identity Provider", "SaaS"],
  okta: ["Identity Provider"],
  onelogin: ["Identity Provider"],
  zeek: ["Network Devices"],
  cisco: ["Network Devices"],
  fortigate: ["Network Devices"],
  huawei: ["Network Devices"],
  juniper: ["Network Devices"],
  rpc_firewall: ["Network Devices"],
  kubernetes: ["Containers"],
  github: ["SaaS"],
  bitbucket: ["SaaS"]
};

var FAMILY_OF_PRODUCT = {
  windows: "WinEventLog", linux: "linux", macos: "macOS", aws: "AWS",
  azure: "Azure", gcp: "GCP", m365: "M365", okta: "Okta", zeek: "zeek",
  kubernetes: "Kubernetes"
};

function load() {
  return {
    attack: JSON.parse(fs.readFileSync(path.join(ROOT, "data", "attack.json"), "utf8")),
    sigma: JSON.parse(fs.readFileSync(path.join(ROOT, "data", "sigma.json"), "utf8"))
  };
}

function platformsFor(rule) {
  var p = String(rule.product || "").toLowerCase();
  return PRODUCT_PLATFORMS[p] || [];
}

function compute() {
  var d = load();
  var tech = d.attack.techniques;
  var rules = d.sigma.rules;
  var tagged = rules.filter(function (r) { return r.techniques.length > 0; });
  var instances = [];
  tagged.forEach(function (r) { r.techniques.forEach(function (t) { instances.push([r, t]); }); });

  var allIds = Object.keys(tech);
  var noStrategy = allIds.filter(function (t) { return tech[t].strategies.length === 0; }).sort();
  var noComponent = allIds.filter(function (t) { return tech[t].components.length === 0; }).sort();

  var distinct = {};
  instances.forEach(function (p) { distinct[p[1]] = 1; });
  var distinctTagged = Object.keys(distinct).sort();

  var mapped = instances.filter(function (p) { return platformsFor(p[0]).length > 0; });
  var unmappedRules = tagged.filter(function (r) { return platformsFor(r).length === 0; });
  var platformMatch = mapped.filter(function (p) {
    var want = platformsFor(p[0]);
    var have = tech[p[1]].analytic_platforms || [];
    return want.some(function (w) { return have.indexOf(w) !== -1; });
  });
  var familyMiss = mapped.filter(function (p) {
    var fam = FAMILY_OF_PRODUCT[String(p[0].product || "").toLowerCase()];
    var ls = tech[p[1]].log_sources || [];
    if (!fam || !ls.length) return false;
    return !ls.some(function (name) { return name.indexOf(fam) === 0; });
  });

  var bill = {};
  distinctTagged.forEach(function (t) {
    (tech[t].log_sources || []).forEach(function (ls) {
      bill[ls] = (bill[ls] || 0) + 1;
    });
  });
  var families = {};
  Object.keys(bill).forEach(function (ls) {
    var f = ls.split(":")[0];
    families[f] = (families[f] || 0) + 1;
  });
  var top = Object.keys(bill).map(function (k) { return { log_source: k, techniques: bill[k] }; })
    .sort(function (a, b) { return b.techniques - a.techniques || (a.log_source < b.log_source ? -1 : 1); })
    .slice(0, 12);

  var tactic = {};
  allIds.forEach(function (t) {
    var k = tech[t].tactic || "unassigned";
    if (!tactic[k]) tactic[k] = { techniques: 0, no_strategy: 0 };
    tactic[k].techniques += 1;
    if (tech[t].strategies.length === 0) tactic[k].no_strategy += 1;
  });
  var sortedTactic = {};
  Object.keys(tactic).sort().forEach(function (k) { sortedTactic[k] = tactic[k]; });

  var levels = {};
  tagged.forEach(function (r) {
    var k = r.level || "unset";
    levels[k] = (levels[k] || 0) + 1;
  });
  var sortedLevels = {};
  Object.keys(levels).sort().forEach(function (k) { sortedLevels[k] = levels[k]; });

  var sortedFamilies = {};
  Object.keys(families).sort(function (a, b) {
    return families[b] - families[a] || (a < b ? -1 : 1);
  }).forEach(function (k) { sortedFamilies[k] = families[k]; });

  return {
    funnel: {
      rules_parsed: rules.length,
      rules_tagged: tagged.length,
      rule_technique_instances: instances.length,
      distinct_techniques: distinctTagged.length,
      instances_with_strategy: instances.filter(function (p) { return tech[p[1]].strategies.length > 0; }).length,
      instances_with_log_source: instances.filter(function (p) { return tech[p[1]].components.length > 0; }).length,
      instances_mapped_logsource: mapped.length,
      instances_platform_match: platformMatch.length,
      rules_unmapped_logsource: unmappedRules.length,
      instances_family_miss: familyMiss.length
    },
    catalog: {
      techniques: allIds.length,
      with_strategy: allIds.filter(function (t) { return tech[t].strategies.length > 0; }).length,
      without_strategy: noStrategy.length,
      without_component: noComponent.length,
      tagged_without_strategy: distinctTagged.filter(function (t) { return tech[t].strategies.length === 0; }).length,
      tagged_without_component: distinctTagged.filter(function (t) { return tech[t].components.length === 0; }).length,
      strategies: d.attack.source.strategies,
      analytics: d.attack.source.analytics,
      components: d.attack.source.components,
      techniques_carrying_retired_field: d.attack.source.techniques_with_retired_field
    },
    collection_bill: {
      distinct_log_sources: Object.keys(bill).length,
      families: sortedFamilies,
      top: top
    },
    gaps: {
      without_strategy: noStrategy,
      tagged_without_component: distinctTagged.filter(function (t) { return tech[t].components.length === 0; }),
      family_miss_examples: familyMiss.slice(0, 10).map(function (p) {
        return {
          rule: p[0].title,
          path: p[0].path,
          product: p[0].product,
          technique: p[1],
          log_sources: (tech[p[1]].log_sources || []).slice(0, 6)
        };
      })
    },
    by_tactic: sortedTactic,
    levels: sortedLevels,
    aggregation_rules: rules.filter(function (r) { return r.has_aggregation; }).length,
    correlation_rules: rules.filter(function (r) { return r.has_correlation; }).length
  };
}

if (require.main === module) {
  process.stdout.write(JSON.stringify(compute(), null, 1));
}

module.exports = { compute: compute, PRODUCT_PLATFORMS: PRODUCT_PLATFORMS };
