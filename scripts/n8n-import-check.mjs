// Proof that the cleaned JSON is still a valid n8n workflow: clean every fixture, import it into a throw-away n8n
// (own folder in the temp directory, your ~/.n8n is not touched), export it back and compare nodes, connections and parameters.
// Needs the n8n CLI on the PATH. Usage: node scripts/n8n-import-check.mjs
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(import.meta.url);
const { redact } = require('../src/redact.js');
const { expand } = require('../test/helpers.js');

const work = mkdtempSync(join(tmpdir(), 'n8n-redact-import-'));
const inDir = join(work, 'in'), outDir = join(work, 'out'), home = join(work, 'n8n-home');
[inDir, outDir, home].forEach((d) => mkdirSync(d, { recursive: true }));

const names = readdirSync(join(ROOT, 'test', 'fixtures')).filter((f) => f.endsWith('.json')).map((f) => f.slice(0, -5));
const cleaned = {};
names.forEach((n, i) => {
  const r = redact(expand(readFileSync(join(ROOT, 'test', 'fixtures', n + '.json'), 'utf8')).text);
  if (!r.ok) throw new Error(n + ': ' + r.error.message);
  const wf = JSON.parse(r.output);
  wf.name = `fx${i}-${n}`;
  delete wf.id; delete wf.meta; delete wf.versionId;           // n8n assigns these itself on import; the placeholders are tested elsewhere
  cleaned[wf.name] = wf;
  writeFileSync(join(inDir, `${i}.json`), JSON.stringify(wf));
});

const env = { ...process.env, N8N_USER_FOLDER: home, N8N_DIAGNOSTICS_ENABLED: 'false', N8N_PERSONALIZATION_ENABLED: 'false', N8N_VERSION_NOTIFICATIONS_ENABLED: 'false' };
const cli = (args) => {
  const r = spawnSync('n8n', args, { env, shell: true, encoding: 'utf8', timeout: 300000 });
  if (r.status !== 0) throw new Error(`n8n ${args.join(' ')} -> exit ${r.status}\n${((r.stdout || '') + (r.stderr || '')).slice(-1200)}`);
  return (r.stdout || '') + (r.stderr || '');
};

let bad = 0;
try {
  const version = cli(['--version']).trim().split(/\s+/).pop();
  cli(['import:workflow', '--separate', `--input="${inDir}"`]);
  cli(['export:workflow', '--all', '--separate', `--output="${outDir}"`]);
  const back = {};
  for (const f of readdirSync(outDir)) { const w = JSON.parse(readFileSync(join(outDir, f), 'utf8')); back[w.name] = w; }
  console.log(`n8n ${version}: imported ${names.length}, exported ${Object.keys(back).length}`);
  for (const name of Object.keys(cleaned)) {
    const a = cleaned[name], b = back[name];
    if (!b) { console.log(`${name}: MISSING after import`); bad += 1; continue; }
    const same = (x, y) => JSON.stringify(x) === JSON.stringify(y);
    const byName = (w) => Object.fromEntries(w.nodes.map((n) => [n.name, n]));
    const A = byName(a), B = byName(b);
    const nodesOk = same(Object.keys(A).sort(), Object.keys(B).sort());
    const connOk = same(a.connections, b.connections);
    const paramsOk = nodesOk && Object.keys(A).every((k) => same(A[k].parameters, B[k].parameters));
    const ok = nodesOk && connOk && paramsOk;
    console.log(`${name}: ${ok ? 'OK' : 'DIFFERENT'} (nodes ${nodesOk ? 'same' : 'differ'}, connections ${connOk ? 'same' : 'differ'}, parameters ${paramsOk ? 'same' : 'differ'})`);
    if (!ok) bad += 1;
  }
} catch (e) { console.log(String(e.message || e)); bad += 1; }
rmSync(work, { recursive: true, force: true });
console.log(bad ? `\n${bad} problem(s)` : '\nAll cleaned fixtures import into n8n and come back the same.');
process.exit(bad ? 1 : 0);
