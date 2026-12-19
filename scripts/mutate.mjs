// Mutation check: a test suite that stays green when a rule is switched off does not test that rule.
// 1. the engine replaced by an empty stub must make the suite red;
// 2. for every rule, a copy of the repository with that rule switched off (every `ctx.on('<id>')` becomes `false`) must be red.
// Exit code 0 only if every case is red.
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const { RULES } = createRequire(import.meta.url)('../src/redact.js');
const SRC = readFileSync(join(ROOT, 'src', 'redact.js'), 'utf8');

function suite(dir) {
  const r = spawnSync(process.execPath, ['--test', 'test/redact.test.js', 'test/hardening.test.js'], { cwd: dir, encoding: 'utf8', timeout: 120000 });
  const failed = (/^ℹ fail (\d+)/m.exec(r.stdout) || [])[1];
  return { red: r.status !== 0, failed: Number(failed || 0), status: r.status };
}
function copy() {
  const dir = mkdtempSync(join(tmpdir(), 'n8n-redact-mut-'));
  cpSync(join(ROOT, 'src'), join(dir, 'src'), { recursive: true });
  cpSync(join(ROOT, 'test'), join(dir, 'test'), { recursive: true });
  return dir;
}

let bad = 0;
const base = suite(ROOT);
console.log(`unmodified code: ${base.red ? 'RED (the suite fails before any mutation: fix the tests first)' : 'green'}`);
if (base.red) process.exit(1);

{
  const dir = copy();
  writeFileSync(join(dir, 'src', 'redact.js'), "module.exports = { redact() { return { ok: false, error: { message: 'stub' }, findings: [], warnings: [] }; }, RULES: [] };\n");
  const r = suite(dir);
  console.log(`engine replaced by a stub: ${r.red ? 'RED' : 'GREEN  <-- the suite checks nothing'} (${r.failed} failing tests)`);
  if (!r.red) bad += 1;
  rmSync(dir, { recursive: true, force: true });
}

for (const rule of RULES) {
  const dir = copy();
  const needle = `ctx.on('${rule.id}')`;
  const count = SRC.split(needle).length - 1;
  if (count === 0) { console.log(`${rule.id}: no ${needle} in the code to switch off`); bad += 1; rmSync(dir, { recursive: true, force: true }); continue; }
  writeFileSync(join(dir, 'src', 'redact.js'), SRC.split(needle).join('false'));
  const r = suite(dir);
  console.log(`${rule.id.padEnd(17)} switched off (${count} switch${count > 1 ? 'es' : ''}): ${r.red ? 'RED' : 'GREEN  <-- no test needs this rule'} (${r.failed} failing tests)`);
  if (!r.red) bad += 1;
  rmSync(dir, { recursive: true, force: true });
}

console.log(bad ? `\n${bad} case(s) stayed green: the suite is too weak there.` : `\nAll ${RULES.length} rules and the stub are caught: the suite goes red every time.`);
process.exit(bad ? 1 : 0);
