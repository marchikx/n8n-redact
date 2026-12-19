'use strict';
// Hardening: hostile and odd input, things an automated security review pointed at, and what the source may not contain.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { redact } = require('../src/redact.js');
const { node, wf, http, note, set } = require('./helpers');

const run = (w, opts) => redact(JSON.stringify(w), opts);

test('a real secret that merely contains the word "example" is still replaced; a plain stand-in is not', () => {
  const real = 'Xexample9Lq3KpLw82XhTb7NcVd4';
  const w = wf([http('Call', { sendHeaders: true, headerParameters: { parameters: [{ name: 'X-API-Key', value: real }, { name: 'X-Other-Token', value: 'YOUR_API_KEY_HERE' }, { name: 'X-Third-Token', value: '<your token>' }] } })]);
  const r = run(w);
  assert.ok(!r.output.includes(real));
  const h = JSON.parse(r.output).nodes[0].parameters.headerParameters.parameters;
  assert.equal(h[1].value, 'YOUR_API_KEY_HERE');
  assert.equal(h[2].value, '<your token>');
});

test('the workflow name is cleaned too (it is not used by connections)', () => {
  const r = run(wf([set('S', [['a', 'b']])], { name: 'Invoices for maria.lopez@northwind-supplies.com' }));
  assert.equal(JSON.parse(r.output).name, 'Invoices for YOUR_EMAIL_1@example.com');
});

test('property names that collide with Object.prototype members do not skip redaction', () => {
  const raw = '{"nodes":[{"name":"N","type":"n8n-nodes-base.noOp","parameters":{"constructor":"maria.lopez@northwind-supplies.com","toString":"+34 612 345 678","__proto__x":"a.b@northwind-supplies.com"},"hasOwnProperty":"c.d@northwind-supplies.com","constructor":"e.f@northwind-supplies.com"}],"connections":{}}';
  const r = redact(raw);
  assert.equal(r.ok, true);
  for (const s of ['maria.lopez@', '+34 612', 'a.b@northwind', 'c.d@northwind', 'e.f@northwind']) assert.ok(!r.output.includes(s), s);
});

test('a field name that looks like an email or a key is reported, not rewritten', () => {
  const r = run(wf([node('n8n-nodes-base.noOp', 'Keys', { map: { 'maria.lopez@northwind-supplies.com': 'x' } })]));
  assert.ok(JSON.parse(r.output).nodes[0].parameters.map['maria.lopez@northwind-supplies.com'] === 'x');
  assert.ok(r.warnings.some((x) => x.type === 'private-key-name'));
});

test('hostile text stays text: HTML in names and values passes through as plain strings, nothing is evaluated', () => {
  const r = run(wf([note('<img src=x onerror=alert(1)>', '<script>alert(1)</script> a.b@northwind-supplies.com')]));
  assert.equal(r.ok, true);
  const o = JSON.parse(r.output);
  assert.equal(o.nodes[0].name, '<img src=x onerror=alert(1)>');
  assert.equal(o.nodes[0].parameters.content, '<script>alert(1)</script> YOUR_EMAIL_1@example.com');
});

test('a 5 MB workflow is cleaned in under 6 seconds (about 2 s alone on a laptop; the suite runs files in parallel)', () => {
  const nodes = [];
  for (let i = 0; i < 400; i += 1) nodes.push(node('n8n-nodes-base.code', 'Code ' + i, { jsCode: ('const x' + i + ' = ' + i + '; // note about orders and customers number ' + i + '\n').repeat(220) + "const apiKey = 'Zk3VdXq9LtZ4bNc8WdY3pHj6SfA" + i + "';" }));
  const text = JSON.stringify(wf(nodes));
  assert.ok(text.length > 4.5e6, 'fixture size ' + text.length);
  const t0 = Date.now();
  const r = redact(text);
  assert.equal(r.ok, true);
  assert.ok(Date.now() - t0 < 6000, 'took ' + (Date.now() - t0) + ' ms');
  assert.ok(!r.output.includes('Zk3VdXq9LtZ4bNc8WdY3pHj6SfA'));
});

test('deeply nested JSON does not crash the page', () => {
  let s = '"leaf"';
  for (let i = 0; i < 400; i += 1) s = '{"a":' + s + '}';
  const r = redact('{"nodes":[{"name":"Deep","type":"x","parameters":' + s + '}],"connections":{}}');
  assert.equal(r.ok, true);
});

// ---------------------------------------------------------------------------------------------------------------
// What the shipped source may not contain: no network, no storage, no HTML injection, no dynamic code
// ---------------------------------------------------------------------------------------------------------------
const FORBIDDEN = [/\bfetch\s*\(/, /XMLHttpRequest/, /WebSocket/, /sendBeacon/, /localStorage/, /sessionStorage/, /indexedDB/, /document\.cookie/, /\.innerHTML\b/, /\.outerHTML\b/, /insertAdjacentHTML/, /document\.write/, /\beval\s*\(/, /new Function/, /\bimport\s*\(/, /importScripts/, /navigator\.serviceWorker/, /window\.open/, /location\s*(\.href)?\s*=[^=]/];
const SRC_DIR = path.join(__dirname, '..', 'src');
for (const f of fs.readdirSync(SRC_DIR).filter((n) => /\.(js|html|css)$/.test(n))) {
  test(`source ${f} has no network, storage, HTML-injection or dynamic-code calls`, () => {
    const text = fs.readFileSync(path.join(SRC_DIR, f), 'utf8');
    for (const re of FORBIDDEN) assert.ok(!re.test(text), `${f} matches ${re}`);
  });
}

test('pinData of an unexpected shape never reaches the output untouched (all three modes)', () => {
  for (const pin of ['maria.lopez@northwind-supplies.com and Maria Lopez', ['maria.lopez@northwind-supplies.com'], 4242424242, null]) {
    for (const mode of ['values', 'keep', 'remove']) {
      const r = redact(JSON.stringify({ nodes: [], connections: {}, pinData: pin }), { pinData: mode });
      assert.equal(r.ok, true);
      assert.ok(!r.output.includes('maria.lopez@'), mode + ' ' + JSON.stringify(pin));
      if (mode === 'values') assert.ok(!r.output.includes('Maria Lopez') && !r.output.includes('4242424242'), 'values ' + JSON.stringify(pin));
    }
  }
});
