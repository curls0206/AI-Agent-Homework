// Read evidence/experiment/results.jsonl and compute the figures quoted in the documents.
const fs = require("fs");
const path = require("path");

const EVIDENCE = path.join(__dirname, "..", "evidence");
const CASES = path.join(__dirname, "..", "..", "..", "cases");
const VARIANTS = ["before", "after"];
const TRIALS = 3;

function rows() {
  const file = path.join(EVIDENCE, "experiment", "results.jsonl");
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));
}

function cases() {
  return fs.readdirSync(CASES).filter((n) => fs.existsSync(path.join(CASES, n, "scenario.json"))).sort()
    .map((name) => {
      const s = JSON.parse(fs.readFileSync(path.join(CASES, name, "scenario.json"), "utf8"));
      return { name, cve: s.task.cve_id, cwe: s.task.cwe_id, language: s.task.language,
        located: (s.locations || []).length > 0 };
    });
}

const mean = (xs) => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : 0);
const median = (xs) => {
  if (!xs.length) return 0;
  const s = [...xs].sort((a, b) => a - b), m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};

function stats(list) {
  const ok = list.filter((r) => !r.error);
  const wins = ok.filter((r) => r.verified);
  const calls = ok.reduce((a, r) => a + r.model_calls, 0);
  const bad = ok.reduce((a, r) => a + r.format_failures, 0);
  return {
    runs: ok.length, wins: wins.length, crashed: list.length - ok.length,
    rate: ok.length ? `${wins.length}/${ok.length}（${Math.round((100 * wins.length) / ok.length)}%）` : "—",
    rounds: ok.length ? mean(ok.map((r) => r.rounds)).toFixed(2) : "—",
    roundsWin: wins.length ? mean(wins.map((r) => r.rounds)).toFixed(2) : "—",
    calls: ok.length ? mean(ok.map((r) => r.model_calls)).toFixed(2) : "—",
    tool: calls ? `${Math.round((100 * (calls - bad)) / calls)}%` : "—",
    latency: ok.length ? Math.round(mean(ok.map((r) => r.wall_seconds))) : "—",
    latencyMedian: ok.length ? Math.round(median(ok.map((r) => r.wall_seconds))) : "—",
    latencyWin: wins.length ? Math.round(mean(wins.map((r) => r.wall_seconds))) : "—",
    latencyMax: ok.length ? Math.round(Math.max(...ok.map((r) => r.wall_seconds))) : "—",
  };
}

function summary() {
  const all = rows(), list = cases();
  const byVariant = Object.fromEntries(VARIANTS.map((v) => [v, stats(all.filter((r) => r.variant === v))]));
  const perCase = list.map((c) => {
    const mine = (v) => all.filter((r) => r.variant === v && r.case === c.name && !r.error);
    return { ...c, before: mine("before"), after: mine("after") };
  });
  const group = (located) => Object.fromEntries(VARIANTS.map((v) => [v, stats(all.filter((r) =>
    r.variant === v && list.some((c) => c.name === r.case && c.located === located)))]));
  const tally = (key, v) => {
    const out = {};
    for (const r of all.filter((x) => x.variant === v && !x.error)) {
      for (const [k, n] of Object.entries(r[key] || {})) out[k] = (out[k] || 0) + n;
    }
    return Object.entries(out).sort((a, b) => b[1] - a[1]);
  };
  const expected = list.length * VARIANTS.length * TRIALS;
  return {
    total: all.length, expected, complete: all.filter((r) => !r.error).length === expected,
    byVariant, perCase, located: group(true), agent: group(false),
    rejections: { before: tally("oracle_rejections", "before"), after: tally("oracle_rejections", "after") },
    formats: { before: tally("format_reasons", "before"), after: tally("format_reasons", "after") },
  };
}

module.exports = { summary, cases, EVIDENCE };
