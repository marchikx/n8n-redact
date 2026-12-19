import { cpSync, mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
// Mutation check for the built page: break a copy of docs/index.html in 16 ways; test/build.test.js must go red every time.
// Usage: node scripts/mutate-build.mjs
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
const SRC = join(dirname(fileURLToPath(import.meta.url)), '..');
const muts = [
  ['external script tag', (h) => h.replace('</head>', '<script src="https://cdn.example.com/a.js"></script></head>')],
  ['external stylesheet link', (h) => h.replace('</head>', '<link rel="stylesheet" href="https://cdn.example.com/a.css"></head>')],
  ["unsafe-inline in policy", (h) => h.replace("default-src 'none';", "default-src 'none'; script-src-elem 'unsafe-inline';")],
  ['form-action removed', (h) => h.replace("form-action 'none'; ", '')],
  ['default-src self', (h) => h.replace("default-src 'none'", "default-src 'self'")],
  ['word "safe" in text', (h) => h.replace('Nothing is sent or stored.', 'Nothing is sent or stored, so it is safe.')],
  ['word "guarantee" in script', (h) => h.replace("'use strict';", "'use strict'; /* we guarantee it */")],
  ['inline style attribute', (h) => h.replace('<main id="main">', '<main id="main" style="color:red">')],
  ['onclick handler', (h) => h.replace('id="go"', 'id="go" onclick="1"')],
  ['fetch in script', (h) => h.replace("'use strict';", "'use strict'; fetch('/x');")],
  ['link to another site', (h) => h.replace('href="#verify"', 'href="https://example.com/"')],
  ['one byte changed (hash and stale build)', (h) => h.replace('Redact an n8n workflow before you share it</h1>', 'Redact an n8n workflow before you share it!</h1>')],
  ['CRLF line ends', (h) => h.replace(/\n/g, '\r\n')],
  ['missing noscript', (h) => h.replace(/<noscript>[\s\S]*?<\/noscript>/, '')],
  ['mail ref removed', (h) => h.split('(ref%3A%20forum-redact)').join('')],
  ['unknown id used by app.js (rename button)', (h) => h.replace('id="copy"', 'id="copy2"')],
];
let bad = 0;
for (const [name, fn] of muts) {
  const d = mkdtempSync(join(tmpdir(), 'mutb-'));
  for (const x of ['src', 'scripts', 'test', 'docs', 'package.json']) cpSync(join(SRC, x), join(d, x), { recursive: true });
  const f = join(d, 'docs', 'index.html');
  const before = readFileSync(f, 'utf8'); const after = fn(before);
  if (before === after) { console.log('NOCHANGE', name); bad++; continue; }
  writeFileSync(f, after);
  let red = false;
  try { execFileSync(process.execPath, ['--test', 'test/build.test.js'], { cwd: d, stdio: 'pipe' }); } catch { red = true; }
  console.log(red ? 'RED  ' : 'GREEN', name); if (!red) bad++;
  rmSync(d, { recursive: true, force: true });
}
console.log(bad ? `FAILED: ${bad} mutation(s) not caught` : 'ALL MUTATIONS CAUGHT (' + muts.length + ')');
process.exit(bad ? 1 : 0);
