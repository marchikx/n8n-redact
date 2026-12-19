// Scan of recent posts on the public n8n community forum: how many contain a workflow JSON, and how many of those JSONs carry
// what n8n's own Download does not remove. It stores COUNTS and post ids only, never a key or an address. Pauses 0.8 s between pages.
// Usage: node research/forum_scan.mjs [pages=40] [out.json]
import { writeFileSync } from 'node:fs';
const PAGES = Number(process.argv[2] || 40);
const out = process.argv[3] || 'forum_scan.json';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const RX = {
  bearer: /Bearer\s+(?!\{\{)[A-Za-z0-9._~+\/=-]{20,}/,
  known_prefix: /\b(sk-[A-Za-z0-9_-]{20,}|sk_(live|test)_[A-Za-z0-9]{16,}|xox[abprs]-[A-Za-z0-9-]{10,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16}|\d{8,10}:[A-Za-z0-9_-]{35}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})/,
  instance_url: /https?:\/\/(?!(?:your|my|example|localhost|127\.|host\.docker|n8n\.example))[a-z0-9-]+(?:\.[a-z0-9-]+)*\.n8n\.cloud/i,
  webhook_uuid_path: /"path"\s*:\s*"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"/i,
  instance_id: /"instanceId"\s*:\s*"[0-9a-f]{64}"/,
  email: /[A-Za-z0-9._%+-]+@(?!example\.|test\.|domain\.|email\.com|your)[A-Za-z0-9-]+\.[A-Za-z]{2,}/,
  sensitive_literal: /"name"\s*:\s*"(authorization|x-api-key|api[-_]?key|apikey|token|access[-_]?token|secret|password|x-auth-token)"\s*,\s*"value"\s*:\s*"(?!=|\{\{)[^"]{6,}"/i,
  credentials_block: /"credentials"\s*:\s*\{/,
  pin_data: /"pinData"\s*:\s*\{\s*"/,
};
const realLooking = (v) => v.length >= 16 && /[A-Za-z]/.test(v) && /\d/.test(v) && !/(your|xxx|example|placeholder|token_here|redacted|\*\*\*|<|replace|insert|here|abc|123456|sample|dummy|test)/i.test(v);
const VAL = {
  bearer: /Bearer\s+(?!\{\{)([A-Za-z0-9._~+\/=-]{20,})/g,
  sensitive_literal: /"name"\s*:\s*"(?:authorization|x-api-key|api[-_]?key|apikey|token|access[-_]?token|secret|password|x-auth-token)"\s*,\s*"value"\s*:\s*"(?!=|\{\{)([^"]{6,})"/gi,
};
let before = null, seen = new Set(), total = 0, withJson = 0, minId = Infinity, maxId = 0, oldest = null, newest = null;
const counts = Object.fromEntries(Object.keys(RX).map((k) => [k, 0])); counts.bearer_real_looking = 0; counts.sensitive_literal_real_looking = 0; let anyReal = 0;
const anyLeak = { posts: 0 }; const examples = Object.fromEntries(Object.keys(RX).map((k) => [k, []]));
for (let i = 0; i < PAGES; i++) {
  const url = 'https://community.n8n.io/posts.json' + (before ? `?before=${before}` : '');
  const r = await fetch(url, { headers: { 'user-agent': 'redact-check/1.0' } });
  if (!r.ok) { console.error('HTTP', r.status, url); break; }
  const j = await r.json(); const ps = j.latest_posts || [];
  if (!ps.length) break;
  for (const p of ps) {
    if (seen.has(p.id)) continue; seen.add(p.id); total++;
    minId = Math.min(minId, p.id); maxId = Math.max(maxId, p.id);
    if (!oldest || p.created_at < oldest) oldest = p.created_at; if (!newest || p.created_at > newest) newest = p.created_at;
    const raw = p.raw || '';
    if (!(/"nodes"\s*:\s*\[/.test(raw) && /"connections"\s*:\s*\{/.test(raw))) continue;
    withJson++;
    let leak = false;
    for (const [k, rx] of Object.entries(RX)) if (rx.test(raw)) { counts[k]++; if (!['credentials_block', 'pin_data'].includes(k)) leak = true; if (examples[k].length < 5) examples[k].push(`${p.topic_id}/${p.post_number}`); }
    let real = false;
    for (const [k, rx] of Object.entries(VAL)) { const vals = [...raw.matchAll(rx)].map((m) => m[1]); if (vals.some(realLooking)) { counts[k + '_real_looking']++; real = true; } }
    if (real) anyReal++;
    if (leak) anyLeak.posts++;
  }
  before = Math.min(...ps.map((p) => p.id));
  await sleep(800);
}
const res = { scanned_at: new Date().toISOString(), posts_scanned: total, oldest, newest, posts_with_workflow_json: withJson, posts_with_at_least_one_leak_type: anyLeak.posts, posts_with_real_looking_secret_literal: anyReal, by_type: counts, example_post_ids_no_values: examples,
  note: 'leak types = bearer|known_prefix|instance_url|webhook_uuid_path|instance_id|email; credentials_block and pin_data are counted but are not leaks by themselves' };
writeFileSync(out, JSON.stringify(res, null, 1));
console.log(JSON.stringify(res, null, 1));
