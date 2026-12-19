// Runs the redaction engine over every workflow JSON in a window of public forum posts and keeps only COUNTERS.
// Nothing from a post is written to disk: no text, no values, no names. Post ids appear only if something failed.
// Usage: node research/corpus-run.mjs [out.json] [fromISO] [toISO]
// The window defaults to the one in forum_scan.mjs's result (2026-10-16 .. 2026-12-18). Pauses 0.9 s between pages.
import { createRequire } from 'node:module';
import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { redact, RULES } = require(join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'redact.js'));

const OUT = process.argv[2] || 'corpus_run.json';
const FROM = process.argv[3] || '2026-10-16T19:46:07.720Z';
const TO = process.argv[4] || '2026-12-18T23:26:39.971Z';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// The same patterns forum_scan.mjs uses, so the second look at the output is not our own opinion of what a leak is.
const RX = {
  bearer: /Bearer\s+(?!\{\{)[A-Za-z0-9._~+\/=-]{20,}/,
  known_prefix: /\b(sk-[A-Za-z0-9_-]{20,}|sk_(live|test)_[A-Za-z0-9]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|\d{8,10}:[A-Za-z0-9_-]{35}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/,
  instance_url: /https?:\/\/(?!(?:your|my|example|localhost|127\.|host\.docker|n8n\.example))[a-z0-9-]+(?:\.[a-z0-9-]+)*\.n8n\.cloud/i,
  webhook_uuid_path: /"path"\s*:\s*"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"/i,
  instance_id: /"instanceId"\s*:\s*"[0-9a-f]{64}"/,
  email: /[A-Za-z0-9._%+-]+@(?!example\.|test\.|domain\.|email\.com|your)[A-Za-z0-9-]+\.[A-Za-z]{2,}/,
  sensitive_literal: /"name"\s*:\s*"(authorization|x-api-key|api[-_]?key|apikey|token|access[-_]?token|secret|password|x-auth-token)"\s*,\s*"value"\s*:\s*"(?!=|\{\{)[^"]{6,}"/i,
};
// A literal under a secret-looking name is a leak only if it looks real. Stand-ins the author typed ("<token>", "YOUR_KEY") and our own
// placeholders do not count (the same "real looking" filter forum_scan.mjs uses).
const VAL = /"name"\s*:\s*"(?:authorization|x-api-key|api[-_]?key|apikey|token|access[-_]?token|secret|password|x-auth-token)"\s*,\s*"value"\s*:\s*"(?!=|\{\{)([^"]{6,})"/gi;
const realLooking = (v) => v.length >= 16 && /[A-Za-z]/.test(v) && /\d/.test(v) && !/(your|xxx|example|placeholder|token_here|redacted|\*\*\*|<|replace|insert|here|abc|123456|sample|dummy|test)/i.test(v);
const isOurs = (v) => /^YOUR_[A-Z0-9_]+_\d+(@example\.com)?$/.test(v) || v === '[redacted]';
const literals = (t) => { const vals = [...t.matchAll(VAL)].map((m) => m[1]); return { loose: vals.length > 0, real: vals.some((v) => realLooking(v) && !isOurs(v)), standin: vals.some((v) => !isOurs(v)) }; };
const isWorkflowPost = (raw) => /"nodes"\s*:\s*\[/.test(raw) && /"connections"\s*:\s*\{/.test(raw);

function candidates(raw) {
  const out = [];
  for (const m of raw.matchAll(/```[A-Za-z0-9_-]*[ \t]*\r?\n([\s\S]*?)```/g)) if (/"nodes"\s*:\s*\[/.test(m[1]) && /"connections"\s*:\s*\{/.test(m[1])) out.push(m[1].trim());
  if (out.length) return out;
  const a = raw.indexOf('{'), b = raw.lastIndexOf('}');
  return a >= 0 && b > a ? [raw.slice(a, b + 1)] : [];
}
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const bump = (o, k, n = 1) => { o[k] = (o[k] || 0) + n; };

const R = {
  run_at: new Date().toISOString(), engine_rules: RULES.length, window: { from: FROM, to: TO },
  pages: 0, posts_fetched: 0, posts_in_window: 0, posts_with_workflow_signature: 0, posts_with_a_parsed_workflow: 0,
  json_blocks: 0, parsed_ok: 0, parse_failed: { total: 0, truncated_or_cut: 0, other: 0 },
  engine_ok: 0, output_parses: 0, nodes_equal: 0, connections_equal: 0, idempotent: 0, not_idempotent: 0,
  total_nodes: 0, total_replacements: 0,
  post_raw_has: {}, input_has: {}, output_has: {}, input_literal_real_looking: 0, output_standin_literals_left_alone: 0,
  rule_hits: {}, warnings_by_type: {}, jsons_with_look_list: 0, share_with_look_list: 0,
  failures: { post_ids: [], kinds: {} }, seconds: 0,
};
for (const r of RULES) R.rule_hits[r.id] = { jsons: 0, replacements: 0 };
for (const k of Object.keys(RX)) { R.post_raw_has[k] = 0; R.input_has[k] = 0; R.output_has[k] = 0; }
const t0 = Date.now();
const fail = (post, kind) => { bump(R.failures.kinds, kind); if (!R.failures.post_ids.includes(post)) R.failures.post_ids.push(post); };
const seen = new Set();
let before = null, done = false;

while (!done) {
  const url = 'https://community.n8n.io/posts.json' + (before ? `?before=${before}` : '');
  let j = null;
  for (let attempt = 0; attempt < 5 && !j; attempt += 1) {
    const r = await fetch(url, { headers: { 'user-agent': 'redact-check/1.0' } });
    if (r.ok) j = await r.json(); else { console.error('HTTP', r.status, 'wait'); await sleep(8000 * (attempt + 1)); }
  }
  if (!j) { console.error('giving up at', before); break; }
  const ps = j.latest_posts || [];
  if (!ps.length) break;
  R.pages += 1;
  for (const p of ps) {
    if (seen.has(p.id)) continue; seen.add(p.id); R.posts_fetched += 1;
    if (p.created_at < FROM) { done = true; continue; }
    if (p.created_at > TO) continue;
    R.posts_in_window += 1;
    const raw = p.raw || '';
    if (!isWorkflowPost(raw)) continue;
    R.posts_with_workflow_signature += 1;
    for (const k of Object.keys(RX)) if (RX[k].test(raw)) R.post_raw_has[k] += 1;
    let parsedAny = false;
    for (const text of candidates(raw)) {
      R.json_blocks += 1;
      const res = redact(text);
      if (!res.ok) {
        R.parse_failed.total += 1;
        if (/Unexpected end|Unterminated|Expected .* after|position \d+ \(line \d+ column \d+\)$/.test(res.error.message) && !/Unexpected token/.test(res.error.message)) R.parse_failed.truncated_or_cut += 1; else R.parse_failed.other += 1;
        continue;
      }
      parsedAny = true; R.parsed_ok += 1; R.engine_ok += 1;
      for (const k of Object.keys(RX)) if (RX[k].test(text)) R.input_has[k] += 1;
      if (literals(text).real) R.input_literal_real_looking += 1;
      let out = null;
      try { out = JSON.parse(res.output); R.output_parses += 1; } catch { fail(p.id, 'output_not_json'); continue; }
      const inp = JSON.parse(text);
      const a = Array.isArray(inp) ? inp : [inp], b = Array.isArray(out) ? out : [out];
      const nodesOf = (x) => (Array.isArray(x.nodes) ? x.nodes : []);
      R.total_nodes += a.reduce((s, x) => s + nodesOf(x).length, 0);
      if (a.length === b.length && a.every((x, i) => nodesOf(x).length === nodesOf(b[i]).length && nodesOf(x).every((n, k) => ['id', 'type', 'typeVersion', 'position', 'disabled'].every((f) => eq(n[f], nodesOf(b[i])[k][f]))))) R.nodes_equal += 1; else fail(p.id, 'nodes_changed');
      if (a.length === b.length && a.every((x, i) => eq(x.connections, b[i].connections))) R.connections_equal += 1; else fail(p.id, 'connections_changed');
      for (const k of Object.keys(RX)) {
        if (k === 'sensitive_literal') {
          const L = literals(res.output);
          if (L.real) { R.output_has[k] += 1; fail(p.id, 'residual_' + k); }
          if (L.standin) R.output_standin_literals_left_alone += 1;
        } else if (RX[k].test(res.output)) { R.output_has[k] += 1; fail(p.id, 'residual_' + k); }
      }
      const again = redact(res.output);
      if (again.ok && again.summary.total === 0) R.idempotent += 1; else { R.not_idempotent += 1; fail(p.id, 'not_idempotent'); }
      R.total_replacements += res.summary.total;
      const hit = new Set();
      for (const f of res.findings) { R.rule_hits[f.rule].replacements += f.count; hit.add(f.rule); }
      for (const id of hit) R.rule_hits[id].jsons += 1;
      const look = res.warnings.filter((w) => w.type !== 'not-workflow' && w.type !== 'large-number');
      for (const w of res.warnings) bump(R.warnings_by_type, w.type);
      if (look.length) R.jsons_with_look_list += 1;
    }
    if (parsedAny) R.posts_with_a_parsed_workflow += 1;
  }
  before = Math.min(...ps.map((p) => p.id));
  if (R.pages % 20 === 0) console.error('pages', R.pages, 'posts', R.posts_fetched, 'signature', R.posts_with_workflow_signature);
  await sleep(900);
}
R.share_with_look_list = R.parsed_ok ? Math.round((1000 * R.jsons_with_look_list) / R.parsed_ok) / 10 : 0;
R.seconds = Math.round((Date.now() - t0) / 1000);
R.note = 'Counters only. No post text, values or names are stored. output_has are matches of the forum_scan.mjs patterns in the REDACTED output (for literals under secret-looking names only values that look real count); they should be 0. post_raw_has counts the whole post text, input_has only the JSON block.';
writeFileSync(OUT, JSON.stringify(R, null, 1));
console.log(JSON.stringify(R, null, 1));
