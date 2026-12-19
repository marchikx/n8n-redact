'use strict';
// The built page, docs/index.html: one file, no outside addresses, a policy that matches the code it contains,
// and a hash that matches the file. Also: the committed page is exactly what `npm run build` makes from src/.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { FORBIDDEN } = require('./helpers');

const ROOT = path.join(__dirname, '..');
const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');
const html = read('docs/index.html');
const sha = (s, enc) => crypto.createHash('sha256').update(s, 'utf8').digest(enc);

const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)];
const styles = [...html.matchAll(/<style\b([^>]*)>([\s\S]*?)<\/style>/g)];
const csp = (html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]*)">/) || [])[1] || '';
const directive = (name) => { const m = csp.split(';').map((s) => s.trim()).find((s) => s.startsWith(name + ' ')); return m ? m.slice(name.length).trim() : null; };

// Visible text and the words a reader sees: markup, script and style removed, plus title and description.
const visible = html.replace(/<script\b[\s\S]*?<\/script>|<style\b[\s\S]*?<\/style>/g, ' ').replace(/<[^>]+>/g, ' ');
const metaWords = [...html.matchAll(/<(?:title|meta name="description" content=")([^<"]*)/g)].map((m) => m[1]).join(' ');

test('one file: exactly one inline script and one inline style, nothing loaded from elsewhere', () => {
  assert.equal(scripts.length, 1);
  assert.equal(styles.length, 1);
  assert.ok(!/\ssrc\s*=/.test(scripts[0][1]), 'the script has a src attribute');
  for (const m of html.matchAll(/<(link|img|source|video|audio|track|iframe|frame|embed|object|base|form|input[^>]*type="image")\b[^>]*>/gi)) {
    const tag = m[0];
    if (/^<link\b/i.test(tag)) { assert.match(tag, /rel="icon"/, tag); assert.match(tag, /href="data:/, tag); }
    else if (/^<input\b/i.test(tag)) assert.ok(false, 'image input: ' + tag);
    else if (/^<(img|source|video|audio|track)\b/i.test(tag)) assert.match(tag, /src="data:/, tag);
    else assert.ok(false, 'tag that loads or posts something: ' + tag);
  }
  for (const m of html.matchAll(/\s(src|srcset|poster|action|formaction|data|ping)\s*=\s*"([^"]*)"/gi)) assert.match(m[2], /^data:/, `${m[1]}="${m[2]}"`);
});

test('no outside address in the style or in any resource position; links go only to the project or to mail', () => {
  const css = styles[0][2];
  assert.ok(!/@import/i.test(css), '@import in the style');
  for (const m of css.matchAll(/url\(\s*([^)]*)\)/gi)) assert.match(m[1].replace(/^["']/, ''), /^data:/, 'url() in the style: ' + m[0]);
  for (const m of html.matchAll(/<a\b[^>]*?\shref="([^"]*)"/g)) {
    assert.ok(/^(#|mailto:|https:\/\/github\.com\/marchikx\/n8n-redact(\/|$))/.test(m[1]), 'link: ' + m[1]);
  }
  assert.ok(!/<a\b[^>]*\starget=/.test(html), 'a link with target (it would open a new tab with the page still open)');
});

test('the policy blocks everything except this one script and this one style', () => {
  assert.ok(csp, 'no Content-Security-Policy meta');
  assert.equal(directive('default-src'), "'none'");
  assert.equal(directive('form-action'), "'none'");
  assert.equal(directive('base-uri'), "'none'");
  assert.equal(directive('img-src'), 'data:');
  assert.ok(!/unsafe-|\*|https?:|blob:|ws:/.test(csp), 'policy allows more than it should: ' + csp);
  assert.equal(directive('script-src'), `'sha256-${sha(scripts[0][2], 'base64')}'`, 'script hash does not match the script in the page');
  assert.equal(directive('style-src'), `'sha256-${sha(styles[0][2], 'base64')}'`, 'style hash does not match the style in the page');
  assert.ok(html.indexOf('Content-Security-Policy') < html.indexOf('<script'), 'the policy must come before the script');
});

test('nothing the policy would block: no inline style attributes, no inline event handlers, no javascript: links', () => {
  assert.ok(!/<[^>]+\sstyle\s*=/i.test(html), 'a style="…" attribute');
  assert.ok(!/<[^>]+\son[a-z]+\s*=/i.test(html), 'an on…= attribute');
  assert.ok(!/javascript:/i.test(html.replace(scripts[0][2], '')), 'a javascript: URL');
});

test('the page script has no network, storage, HTML-injection or dynamic-code calls', () => {
  for (const re of FORBIDDEN) assert.ok(!re.test(scripts[0][2]), `the page script matches ${re}`);
  for (const re of FORBIDDEN) assert.ok(!re.test(html.replace(scripts[0][2], '')), `the markup matches ${re}`);
});

test('the sha256 file matches docs/index.html, and the page uses LF line ends', () => {
  const line = read('docs/index.html.sha256');
  assert.match(line, /^[0-9a-f]{64} {2}index\.html\n$/);
  assert.equal(line.slice(0, 64), sha(html, 'hex'));
  assert.ok(!html.includes('\r'), 'the page has CR characters: the hash would differ on another machine');
  assert.ok(html.endsWith('</html>\n'));
});

test('the committed page is exactly what the build makes from src/ (no stale build)', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'n8n-redact-build-'));
  try {
    fs.cpSync(path.join(ROOT, 'src'), path.join(tmp, 'src'), { recursive: true });
    fs.cpSync(path.join(ROOT, 'scripts'), path.join(tmp, 'scripts'), { recursive: true });
    execFileSync(process.execPath, [path.join(tmp, 'scripts', 'build.mjs')], { cwd: tmp, stdio: 'pipe' });
    for (const f of ['index.html', 'index.html.sha256', '404.html']) {
      assert.equal(fs.readFileSync(path.join(tmp, 'docs', f), 'utf8'), read('docs/' + f), `docs/${f} is not what src/ builds: run npm run build`);
    }
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
});

test('the page does not promise what it cannot: no "safe", "guarantee", "clean", "secure" in the text, the title or the script', () => {
  const RX = /\b(safe|safely|safety|guarantee[sd]?|guaranteed|clean|cleans|cleaned|cleaning|cleanly|secure[sd]?|securely|100\s?%)\b/i;
  for (const [what, text] of [['text', visible], ['title and description', metaWords], ['script', scripts[0][2]]]) {
    const m = text.match(RX);
    assert.ok(!m, `${what} contains "${m && m[0]}"`);
  }
});

test('every element the script looks up by id exists in the page, and the page has one h1 with no skipped heading level', () => {
  const ids = new Set([...html.replace(scripts[0][2], '').matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
  const wanted = new Set([...read('src/app.js').matchAll(/\$\('([^']+)'\)/g)].map((m) => m[1]));
  for (const id of wanted) assert.ok(ids.has(id), `app.js uses #${id}, the page has no such id`);
  const levels = [...html.replace(scripts[0][2], '').matchAll(/<h([1-6])\b/g)].map((m) => Number(m[1]));
  assert.equal(levels.filter((l) => l === 1).length, 1);
  levels.reduce((prev, l) => { assert.ok(l <= prev + 1, `heading level jumps from ${prev} to ${l}`); return Math.max(prev, l); }, 0);
});

test('what the reader needs is on the page: language, title, sample, no-script note, how to check, the way to write', () => {
  assert.match(html, /<html lang="en">/);
  assert.match(html, /<meta name="viewport" content="width=device-width, initial-scale=1">/);
  assert.match(html, /<title>[^<]{10,}<\/title>/);
  assert.match(html, /id="sample"/);
  assert.match(html, /<noscript>/);
  assert.match(html, /Check that nothing leaves this tab/);
  assert.match(html, /mailto:[^"]*\(ref%3A%20forum-redact\)/, 'the mail link carries the reference');
  assert.match(html, /<meta name="color-scheme"/);
});

test('reduced motion: the style switches animations and transitions off', () => {
  assert.match(styles[0][2], /@media \(prefers-reduced-motion: reduce\)[\s\S]*animation: none !important[\s\S]*transition: none !important/);
});
