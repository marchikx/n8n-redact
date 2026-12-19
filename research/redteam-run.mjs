// Red-team run: a tester who had not seen the code wrote small workflows with invented secrets hidden in unusual places.
// This script runs the engine over them and counts how many invented secrets survive in the output.
// Usage: node research/redteam-run.mjs <fragments.json> [out.json]
// fragments.json: [{ id, place, in_scope_by_rules, workflow, secrets: [..] }]. The output keeps COUNTS and the short "place"
// phrases only; no secret value and no workflow text is written.
import { createRequire } from 'node:module';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const { redact } = require(join(dirname(fileURLToPath(import.meta.url)), '..', 'src', 'redact.js'));
const [, , inFile, outFile = 'redteam_run.json'] = process.argv;
if (!inFile) { console.error('usage: node research/redteam-run.mjs <fragments.json> [out.json]'); process.exit(2); }

const fragments = JSON.parse(readFileSync(inFile, 'utf8'));
const strings = (x, acc = []) => {
  if (typeof x === 'string') acc.push(x);
  else if (Array.isArray(x)) x.forEach((y) => strings(y, acc));
  else if (x && typeof x === 'object') for (const [k, v] of Object.entries(x)) { acc.push(k); strings(v, acc); }
  return acc;
};

const rows = [];
for (const f of fragments) {
  const text = JSON.stringify(f.workflow);
  const secrets = (f.secrets || []).filter((s) => typeof s === 'string' && s.length >= 8);
  const planted = secrets.filter((s) => strings(f.workflow).some((v) => v.includes(s)));
  const res = redact(text);
  const outStrings = res.ok ? strings(JSON.parse(res.output)).join('\n') : text;
  const surviving = planted.filter((s) => outStrings.includes(s));
  const place = String(f.place || '');
  rows.push({
    id: f.id, place: secrets.some((s) => place.includes(s)) ? '(withheld: contained a value)' : place,
    in_scope_by_rules: !!f.in_scope_by_rules, engine_ok: res.ok, replacements: res.ok ? res.summary.total : 0,
    secrets_planted: planted.length, secrets_not_in_workflow: secrets.length - planted.length, secrets_surviving: surviving.length,
  });
}
const sum = (a, k) => a.reduce((s, r) => s + r[k], 0);
const inScope = rows.filter((r) => r.in_scope_by_rules), outScope = rows.filter((r) => !r.in_scope_by_rules);
const result = {
  run_at: new Date().toISOString(), fragments: rows.length,
  fragments_with_a_survivor: rows.filter((r) => r.secrets_surviving > 0).length,
  secrets_planted: sum(rows, 'secrets_planted'), secrets_surviving: sum(rows, 'secrets_surviving'),
  in_scope_by_rules: { fragments: inScope.length, with_a_survivor: inScope.filter((r) => r.secrets_surviving).length, planted: sum(inScope, 'secrets_planted'), surviving: sum(inScope, 'secrets_surviving') },
  outside_the_rules: { fragments: outScope.length, with_a_survivor: outScope.filter((r) => r.secrets_surviving).length, planted: sum(outScope, 'secrets_planted'), surviving: sum(outScope, 'secrets_surviving') },
  engine_failed_on: rows.filter((r) => !r.engine_ok).map((r) => r.id),
  rows,
  note: 'Counts only. A secret "survives" if its exact text is still in any string or key of the output.',
};
writeFileSync(outFile, JSON.stringify(result, null, 1));
console.log(JSON.stringify({ ...result, rows: undefined }, null, 1));
