'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { redact, RULES } = require('../src/redact.js');
const { FAKE, loadFixture, node, wf, http, code, note, set } = require('./helpers');

const run = (w, opts) => redact(JSON.stringify(w), opts);
const ruleIds = (r) => [...new Set(r.findings.map((f) => f.rule))].sort();
const on = (r, rule) => r.findings.filter((f) => f.rule === rule);

// ---------------------------------------------------------------------------------------------------------------
// The whole result: valid JSON, same graph, nothing left, nothing invented
// ---------------------------------------------------------------------------------------------------------------
const FIXTURES = ['http-header-auth', 'webhook', 'set-email', 'pindata', 'code-secrets'];

for (const name of FIXTURES) {
  test(`fixture ${name}: output parses, keeps the node graph, leaves none of the planted secrets`, () => {
    const f = loadFixture(name);
    const r = redact(f.text);
    assert.equal(r.ok, true, r.error && r.error.message);
    const back = JSON.parse(r.output);
    assert.deepEqual(back.connections, f.data.connections, 'connections must be identical');
    assert.deepEqual(back.nodes.map((n) => [n.name, n.type, n.id, n.position]), f.data.nodes.map((n) => [n.name, n.type, n.id, n.position]));
    for (const s of f.secrets) assert.ok(!r.output.includes(s), 'secret survived: ' + s.slice(0, 6) + '…');
    assert.ok(r.findings.length > 0);
    for (const x of r.findings) assert.ok(x.node && x.path && x.rule && x.placeholders.length, 'finding needs node, path, rule, placeholder');
  });

  test(`fixture ${name}: running it again changes nothing`, () => {
    const once = redact(loadFixture(name).text);
    const twice = redact(once.output);
    assert.equal(twice.findings.length, 0, JSON.stringify(twice.findings.slice(0, 3)));
    assert.equal(twice.output, once.output);
  });

  test(`fixture ${name}: the report never contains an original value`, () => {
    const f = loadFixture(name);
    const r = redact(f.text);
    const report = JSON.stringify(r.findings) + JSON.stringify(r.warnings);
    for (const s of f.secrets) assert.ok(!report.includes(s));
  });
}

test('same input gives byte-identical output (deterministic placeholders)', () => {
  const t = loadFixture('http-header-auth').text;
  assert.equal(redact(t).output, redact(t).output);
});

test('same secret twice gets the same placeholder, different secrets get different ones', () => {
  const k1 = 'Zk3VdXq9LtZ4bNc8WdY3pHj6SfA1', k2 = 'Hk29sLmQ8vXr3TgYb7NcWd5ZpA1e';
  const w = wf([
    http('A', { sendHeaders: true, headerParameters: { parameters: [{ name: 'X-API-Key', value: k1 }] } }),
    http('B', { sendHeaders: true, headerParameters: { parameters: [{ name: 'X-API-Key', value: k1 }] } }),
    http('C', { sendHeaders: true, headerParameters: { parameters: [{ name: 'X-API-Key', value: k2 }] } }),
  ]);
  const o = JSON.parse(run(w).output);
  const v = (i) => o.nodes[i].parameters.headerParameters.parameters[0].value;
  assert.equal(v(0), v(1));
  assert.notEqual(v(0), v(2));
  assert.match(v(0), /^YOUR_API_KEY_1$/);
  assert.match(v(2), /^YOUR_API_KEY_2$/);
});

test('harmless values stay: content type, public API URL, expressions, model name, example.com address', () => {
  const w = wf([
    http('Call', {
      method: 'POST', url: 'https://api.stripe.com/v1/charges', sendHeaders: true,
      headerParameters: { parameters: [{ name: 'Content-Type', value: 'application/json' }, { name: 'Accept', value: 'application/json' }, { name: 'Authorization', value: '=Bearer {{ $json.token }}' }, { name: 'X-API-Key', value: '={{ $env.SERVICE_KEY }}' }] },
    }),
    set('Fields', [['to', 'you@example.com'], ['model', 'gpt-4o-mini'], ['token', '={{ $json.accessToken }}']]),
  ]);
  const r = run(w);
  assert.equal(r.findings.length, 0, JSON.stringify(r.findings));
  assert.deepEqual(JSON.parse(r.output), w);
});

test('connections are never rewritten, even when a node name looks private (warning instead)', () => {
  const w = wf([node('n8n-nodes-base.noOp', 'Send to maria@northwind-supplies.com'), node('n8n-nodes-base.noOp', 'Next')]);
  const r = run(w);
  assert.deepEqual(JSON.parse(r.output).connections, w.connections);
  assert.equal(JSON.parse(r.output).nodes[0].name, 'Send to maria@northwind-supplies.com');
  assert.ok(r.warnings.some((x) => x.type === 'node-name-private' && x.node === 'Send to maria@northwind-supplies.com'));
});

test('bad input: not JSON, empty, and a markdown fence around JSON', () => {
  assert.equal(redact('hello').ok, false);
  assert.equal(redact('').ok, false);
  assert.equal(redact('{"nodes": [').ok, false);
  assert.match(redact('{"nodes": [').error.message, /JSON/i);
  const fenced = '```json\n' + JSON.stringify(wf([set('S', [['email', 'a.b@northwind-supplies.com']])])) + '\n```';
  const r = redact(fenced);
  assert.equal(r.ok, true);
  assert.ok(!r.output.includes('a.b@northwind-supplies.com'));
});

test('JSON that is not a workflow is still cleaned, with a warning; an array of workflows is accepted', () => {
  const r = redact(JSON.stringify({ hello: 'a.b@northwind-supplies.com' }));
  assert.equal(r.ok, true);
  assert.ok(r.warnings.some((x) => x.type === 'not-workflow'));
  assert.ok(!r.output.includes('a.b@northwind-supplies.com'));
  const arr = redact(JSON.stringify([wf([set('S', [['email', 'x.y@northwind-supplies.com']])]), wf([set('T', [['email', 'x.y@northwind-supplies.com']])])]));
  assert.equal(arr.ok, true);
  assert.ok(!arr.output.includes('x.y@northwind-supplies.com'));
  assert.equal(JSON.parse(arr.output).length, 2);
});

test('large integers that JSON.parse would round produce a warning', () => {
  const r = redact('{"nodes":[],"connections":{},"x": 1234567890123456789}');
  assert.ok(r.warnings.some((x) => x.type === 'large-number'));
});

test('every rule has an id and a label', () => {
  assert.equal(RULES.length, 13);
  for (const x of RULES) assert.ok(x.id && x.label);
});

// ---------------------------------------------------------------------------------------------------------------
// Rule: credentials
// ---------------------------------------------------------------------------------------------------------------
test('rule credentials: ids and names are replaced, the credential type key stays, one id gets one placeholder', () => {
  const c = (id, name) => ({ httpHeaderAuth: { id, name } });
  const w = wf([
    http('One', {}, { credentials: c('Rk9LtZ4bNc8WdY3p', 'Acme billing key') }),
    http('Two', {}, { credentials: c('Rk9LtZ4bNc8WdY3p', 'Acme billing key') }),
    http('Three', {}, { credentials: c('Pw2TbVdXq9LtZ4bN', 'Other key') }),
  ]);
  const r = run(w);
  const o = JSON.parse(r.output);
  assert.deepEqual(Object.keys(o.nodes[0].credentials), ['httpHeaderAuth']);
  assert.equal(o.nodes[0].credentials.httpHeaderAuth.id, 'YOUR_CREDENTIAL_ID_1');
  assert.equal(o.nodes[0].credentials.httpHeaderAuth.name, 'YOUR_CREDENTIAL_NAME_1');
  assert.deepEqual(o.nodes[1].credentials, o.nodes[0].credentials);
  assert.equal(o.nodes[2].credentials.httpHeaderAuth.id, 'YOUR_CREDENTIAL_ID_2');
  assert.deepEqual(ruleIds(r), ['credentials']);
});

test('rule credentials: a credential name used elsewhere in the file is replaced there too', () => {
  const w = wf([http('H', {}, { credentials: { httpHeaderAuth: { id: 'Rk9LtZ4bNc8WdY3p', name: 'Northwind billing login' } } }), note('Note', 'Uses the Northwind billing login credential.')]);
  const o = JSON.parse(run(w).output);
  assert.ok(!JSON.stringify(o).includes('Northwind billing login'));
  assert.match(o.nodes[1].parameters.content, /YOUR_CREDENTIAL_NAME_1/);
});

// ---------------------------------------------------------------------------------------------------------------
// Rule: named-secrets
// ---------------------------------------------------------------------------------------------------------------
test('rule named-secrets: header, query and body values under secret-looking names, scheme words kept', () => {
  const w = wf([http('Call', {
    sendHeaders: true,
    headerParameters: { parameters: [{ name: 'Authorization', value: 'Bearer Qm4TbVdXq9LtZ4bNc8Wd' }, { name: 'X-Auth-Token', value: 'Jr7NcHd5YjEq9ZfK3pLw' }, { name: 'Content-Type', value: 'application/json' }, { name: 'Authorization', value: 'Basic cHJveHk6U2VjcmV0cGFzczk5' }] },
    sendQuery: true, queryParameters: { parameters: [{ name: 'api_key', value: 'Vx2LmP3xV7kRw2TbHn5' }, { name: 'key', value: 'Wb8ZkV3mXr9TbLw2Nc' }, { name: 'page', value: '2' }] },
    sendBody: true, bodyParameters: { parameters: [{ name: 'client_secret', value: 'Fu6JiO4Hk29sLmQ8vX' }, { name: 'password', value: 'hunter2hunter2' }, { name: 'email_subject', value: 'Hello' }] },
  })]);
  const r = run(w);
  const p = JSON.parse(r.output).nodes[0].parameters;
  const h = p.headerParameters.parameters;
  assert.equal(h[0].value, 'Bearer YOUR_TOKEN_1');
  assert.equal(h[1].value, 'YOUR_TOKEN_2');
  assert.equal(h[2].value, 'application/json');
  assert.equal(h[3].value, 'Basic YOUR_BASIC_AUTH_1');
  assert.equal(p.queryParameters.parameters[0].value, 'YOUR_API_KEY_1');
  assert.equal(p.queryParameters.parameters[1].value, 'YOUR_API_KEY_2');
  assert.equal(p.queryParameters.parameters[2].value, '2');
  assert.equal(p.bodyParameters.parameters[0].value, 'YOUR_SECRET_1');
  assert.equal(p.bodyParameters.parameters[1].value, 'YOUR_PASSWORD_1');
  assert.equal(p.bodyParameters.parameters[2].value, 'Hello');
  assert.equal(on(r, 'named-secrets').length, 7);
  assert.ok(on(r, 'named-secrets').every((f) => f.node === 'Call' && /parameters\./.test(f.path)));
});

test('rule named-secrets: Set-node fields and plain properties with secret names', () => {
  const w = wf([set('Creds', [['adminPassword', 'Zc3PqW9LtZ4bNc8'], ['apiToken', 'Yt5KmP3xV7kRw2'], ['city', 'Madrid']]), node('n8n-nodes-base.noOp', 'Holder', { options: { apiKey: 'Gg8LmP3xV7kRw2Tb', label: 'x' } })]);
  const o = JSON.parse(run(w).output);
  const a = o.nodes[0].parameters.assignments.assignments;
  assert.equal(a[0].value, 'YOUR_PASSWORD_1');
  assert.equal(a[1].value, 'YOUR_TOKEN_1');
  assert.equal(a[2].value, 'Madrid');
  assert.equal(o.nodes[1].parameters.options.apiKey, 'YOUR_API_KEY_1');
  assert.equal(o.nodes[1].parameters.options.label, 'x');
});

test('rule named-secrets: a secret found once is replaced everywhere else it appears', () => {
  const k = 'Ab3VdXq9LtZ4bNc8WdY3pHj6';
  const w = wf([http('A', { sendHeaders: true, headerParameters: { parameters: [{ name: 'X-API-Key', value: k }] } }), code('B', 'const x = "' + k + '"; return [];'), note('C', 'The key is ' + k + ' (rotate monthly)')]);
  const out = run(w).output;
  assert.ok(!out.includes(k));
});

// ---------------------------------------------------------------------------------------------------------------
// Rule: bearer-basic (text only, no secret-looking names around it)
// ---------------------------------------------------------------------------------------------------------------
test('rule bearer-basic: Bearer and Basic values inside text, prose left alone', () => {
  const w = wf([code('Curl', "const cmd = `curl -H 'Authorization: Bearer Mk9LtZ4bNc8WdY3pHj6S' https://x.test/a -H 'X: Basic dXNlcjpwYXNzd29yZDEyMw=='`;\n// Use Bearer authentication for this endpoint, Basic auth for the other.\nreturn [];")]);
  const r = run(w);
  const src = JSON.parse(r.output).nodes[0].parameters.jsCode;
  assert.match(src, /Bearer YOUR_TOKEN_1/);
  assert.match(src, /Basic YOUR_BASIC_AUTH_1/);
  assert.match(src, /Bearer authentication/);
  assert.match(src, /Basic auth for/);
  assert.deepEqual(ruleIds(r), ['bearer-basic']);
});

test('rule bearer-basic: an expression after Bearer is not touched', () => {
  const r = run(wf([code('E', "const h = 'Authorization: Bearer ' + $json.token; const g = `Bearer ${token}`; return [];")]));
  assert.equal(r.findings.length, 0);
});

// ---------------------------------------------------------------------------------------------------------------
// Rule: token-formats
// ---------------------------------------------------------------------------------------------------------------
const FORMATS = [
  ['Stripe secret key', FAKE.STRIPE_KEY], ['Stripe webhook secret', FAKE.STRIPE_WHSEC], ['OpenAI key', FAKE.OPENAI_KEY], ['Slack bot token', FAKE.SLACK_BOT],
  ['GitHub token', FAKE.GITHUB_PAT], ['AWS access key', FAKE.AWS_KEY], ['Google API key', FAKE.GOOGLE_KEY], ['Telegram bot token', FAKE.TELEGRAM_BOT], ['JWT', FAKE.JWT], ['private key block', FAKE.PRIVATE_KEY],
];
for (const [label, value] of FORMATS) {
  test(`rule token-formats: ${label} written in free text is replaced`, () => {
    const r = run(wf([note('Memo', 'Remember this one: ' + value + ' and do not lose it.')]));
    assert.ok(!r.output.includes(value.split('\n')[1] || value), label + ' survived');
    assert.deepEqual(ruleIds(r), ['token-formats']);
    assert.match(JSON.parse(r.output).nodes[0].parameters.content, /Remember this one: YOUR_[A-Z_]+_1 and do not lose it\./);
  });
}

test('rule token-formats: ordinary long words and UUIDs are not mistaken for keys', () => {
  const r = run(wf([note('Memo', 'Task sk-learn-style naming, run id 3f6d1b9a-7c2e-4f48-a0b1-c2d3e4f50617, build 20261219-1734.')]));
  assert.equal(r.findings.length, 0, JSON.stringify(r.findings));
});

// ---------------------------------------------------------------------------------------------------------------
// Rule: url-secrets
// ---------------------------------------------------------------------------------------------------------------
test('rule url-secrets: user:password@, secret query parameters, Slack, Discord and Telegram URLs', () => {
  const u = (s) => run(wf([http('Call', { url: s })]));
  const url = (r) => JSON.parse(r.output).nodes[0].parameters.url;
  let r = u('https://deploy-bot:Zr7LtZ4bNc8Wd@git.northwind-supplies.com/repo.git');
  assert.equal(url(r), 'https://YOUR_USER_1:YOUR_PASSWORD_1@git.northwind-supplies.com/repo.git');
  r = u('https://data.example-api.com/v1/rows?limit=10&access_token=Qx9LtZ4bNc8WdY3pHj&sort=asc');
  assert.equal(url(r), 'https://data.example-api.com/v1/rows?limit=10&access_token=YOUR_TOKEN_1&sort=asc');
  r = u('https://hooks.slack.com/services/' + FAKE.SLACK_HOOK_PATH);
  assert.equal(url(r), 'https://hooks.slack.com/services/YOUR_WEBHOOK_SECRET_1');
  r = u('https://discord.com/api/webhooks/1184729305618273645/Hk29sLmQ8vXr3TgYb7NcWd5ZpA1eFu6JiO4Qp7ZkV3m');
  assert.equal(url(r), 'https://discord.com/api/webhooks/YOUR_WEBHOOK_SECRET_1');
  r = u('https://api.telegram.org/bot7381920465:AAHk29sLmQ8vXr3TgYb7NcWd5ZpA1eFu6Ji/sendMessage');
  assert.equal(url(r), 'https://api.telegram.org/botYOUR_TOKEN_1/sendMessage');
  assert.ok(ruleIds(r).includes('url-secrets'));
});

test('rule url-secrets: expressions and ordinary query parameters are left alone', () => {
  const r = run(wf([http('Call', { url: '=https://api.example-api.com/v1?token={{ $json.t }}&page=2&q=shoes' })]));
  assert.equal(r.findings.length, 0);
});

// ---------------------------------------------------------------------------------------------------------------
// Rule: text-assignments
// ---------------------------------------------------------------------------------------------------------------
test('rule text-assignments: JSON text, JS constants and KEY=value lines', () => {
  const w = wf([
    http('Body', { sendBody: true, specifyBody: 'json', jsonBody: '{\n  "client_secret": "Sd4LtZ4bNc8WdY3pHj6S",\n  "grant_type": "client_credentials",\n  "note": "keep"\n}' }),
    code('Js', "const apiKey = 'Th6LtZ4bNc8WdY3pHj';\nconst opts = { password: \"Ul8TbVdXq9LtZ4bNc\", retries: 3 };\nconst safe = process.env.API_KEY;\nreturn [];"),
    note('Env', 'DB_PASSWORD=Vm0LtZ4bNc8WdY3 and APP_NAME=shop'),
  ]);
  const r = run(w);
  const o = JSON.parse(r.output);
  assert.match(o.nodes[0].parameters.jsonBody, /"client_secret": "YOUR_SECRET_1"/);
  assert.match(o.nodes[0].parameters.jsonBody, /"grant_type": "client_credentials"/);
  assert.match(o.nodes[1].parameters.jsCode, /const apiKey = 'YOUR_API_KEY_1'/);
  assert.match(o.nodes[1].parameters.jsCode, /password: "YOUR_PASSWORD_1"/);
  assert.match(o.nodes[1].parameters.jsCode, /process\.env\.API_KEY/);
  assert.match(o.nodes[2].parameters.content, /DB_PASSWORD=YOUR_PASSWORD_2 and APP_NAME=shop/);
  assert.deepEqual(ruleIds(r), ['text-assignments']);
});

test('rule text-assignments: expressions and placeholders are left alone', () => {
  const r = run(wf([code('Js', "const token = '={{ $json.t }}';\nconst apiKey = `${process.env.KEY}`;\nconst password = 'YOUR_PASSWORD_HERE';\nreturn [];")]));
  assert.equal(r.findings.length, 0, JSON.stringify(r.findings));
});

// ---------------------------------------------------------------------------------------------------------------
// Rule: webhook-paths
// ---------------------------------------------------------------------------------------------------------------
test('rule webhook-paths: Webhook path and webhookId, the same value gets the same placeholder', () => {
  const f = loadFixture('webhook');
  const r = redact(f.text);
  const o = JSON.parse(r.output);
  const wh = o.nodes[0];
  assert.match(wh.parameters.path, /^YOUR_WEBHOOK_(PATH|ID)_\d+$/);
  assert.match(wh.webhookId, /^YOUR_WEBHOOK_(PATH|ID)_\d+$/);
  assert.equal(wh.parameters.path, wh.webhookId, 'path and webhookId were the same value, so they share a placeholder');
  assert.ok(!r.output.includes(FAKE.WEBHOOK_UUID));
  assert.ok(on(r, 'webhook-paths').some((x) => x.node === 'Webhook' && x.path === 'parameters.path'));
  assert.ok(on(r, 'webhook-paths').some((x) => x.node === 'Webhook' && x.path === 'webhookId'));
});

test('rule webhook-paths: the path inside an n8n webhook URL is replaced, an expression path is kept', () => {
  const w = wf([node('n8n-nodes-base.webhook', 'Hook', { path: '={{ $env.HOOK_PATH }}' }), http('Call', { url: 'https://hooks.northwind-supplies.com/webhook/order-created-7f3a' })]);
  const o = JSON.parse(run(w).output);
  assert.equal(o.nodes[0].parameters.path, '={{ $env.HOOK_PATH }}');
  assert.match(o.nodes[1].parameters.url, /\/webhook\/YOUR_WEBHOOK_PATH_1$/);
});

// ---------------------------------------------------------------------------------------------------------------
// Rule: instance-url
// ---------------------------------------------------------------------------------------------------------------
test('rule instance-url: cloud and self-hosted n8n addresses become a placeholder host; other hosts stay', () => {
  const w = wf([
    http('Cloud', { url: 'https://acme-ops.app.n8n.cloud/webhook/abc' }),
    http('Own', { url: 'https://n8n.northwind-supplies.com/webhook-test/xyz' }),
    http('Local', { url: 'http://localhost:5678/webhook/test' }),
    http('Api', { url: 'https://api.stripe.com/v1/charges' }),
    http('Docs', { url: 'https://docs.n8n.io/hosting/' }),
  ]);
  const r = run(w);
  const u = JSON.parse(r.output).nodes.map((n) => n.parameters.url);
  assert.match(u[0], /^https:\/\/YOUR_N8N_HOST_1\/webhook\//);
  assert.match(u[1], /^https:\/\/YOUR_N8N_HOST_2\/webhook-test\//);
  assert.ok(u[2].startsWith('http://localhost:5678/webhook/'));
  assert.equal(u[3], 'https://api.stripe.com/v1/charges');
  assert.equal(u[4], 'https://docs.n8n.io/hosting/');
  assert.ok(on(r, 'instance-url').length >= 2);
});

test('rule instance-url: a public IPv4 address of a self-hosted n8n is replaced, private and documentation addresses stay', () => {
  const w = wf([
    http('Public', { url: 'http://93.184.216.34:5678/webhook/orders' }),
    http('Lan', { url: 'http://192.168.1.20:5678/webhook/orders' }),
    http('Docker', { url: 'http://172.17.0.2:5678/webhook/orders' }),
    http('Ten', { url: 'http://10.0.0.5:5678/webhook/orders' }),
    http('Loop', { url: 'http://127.0.0.1:5678/webhook/orders' }),
    http('Doc', { url: 'http://203.0.113.7:5678/webhook/orders' }),
    http('Public172', { url: 'http://172.32.0.9/webhook/orders' }),
  ]);
  const r = run(w);
  const u = JSON.parse(r.output).nodes.map((n) => n.parameters.url);
  assert.match(u[0], /^http:\/\/YOUR_N8N_HOST_1\/webhook\//);
  assert.ok(u[1].startsWith('http://192.168.1.20:5678/webhook/'));
  assert.ok(u[2].startsWith('http://172.17.0.2:5678/webhook/'));
  assert.ok(u[3].startsWith('http://10.0.0.5:5678/webhook/'));
  assert.ok(u[4].startsWith('http://127.0.0.1:5678/webhook/'));
  assert.ok(u[5].startsWith('http://203.0.113.7:5678/webhook/'));
  assert.match(u[6], /^http:\/\/YOUR_N8N_HOST_2\/webhook\//);
  assert.ok(!r.output.includes('93.184.216.34') && !r.output.includes('172.32.0.9'));
});

// ---------------------------------------------------------------------------------------------------------------
// Rule: instance-ids
// ---------------------------------------------------------------------------------------------------------------
test('rule instance-ids: meta.instanceId, workflow id, error workflow and Execute Workflow target', () => {
  const f = loadFixture('code-secrets');
  const w = f.data;
  w.id = 'Zq8LmP3xV7kRw2Tb'; w.meta = { instanceId: FAKE.INSTANCE_ID }; w.settings = { errorWorkflow: 'Hd5YjEq9ZfK3pLwA' };
  const r = redact(JSON.stringify(w));
  const o = JSON.parse(r.output);
  assert.equal(o.meta.instanceId, 'YOUR_INSTANCE_ID_1');
  assert.equal(o.id, 'YOUR_WORKFLOW_ID_1');
  assert.equal(o.settings.errorWorkflow, 'YOUR_WORKFLOW_ID_2');
  const sub = o.nodes.find((n) => n.name === 'Run sub-workflow').parameters.workflowId;
  assert.match(sub.value, /^YOUR_WORKFLOW_ID_\d+$/);
  assert.ok(on(r, 'instance-ids').length >= 4);
});

// ---------------------------------------------------------------------------------------------------------------
// Rule: emails
// ---------------------------------------------------------------------------------------------------------------
test('rule emails: addresses anywhere become YOUR_EMAIL_n@example.com, the same address (any case) the same placeholder', () => {
  const w = wf([set('Who', [['to', 'Maria.Lopez@Northwind-Supplies.com'], ['cc', 'maria.lopez@northwind-supplies.com'], ['other', 'ops@northwind-supplies.com']]), note('N', 'Ask ops@northwind-supplies.com, not you@example.com. Icon icon@2x.png.')]);
  const r = run(w);
  const o = JSON.parse(r.output);
  const a = o.nodes[0].parameters.assignments.assignments;
  assert.equal(a[0].value, 'YOUR_EMAIL_1@example.com');
  assert.equal(a[1].value, 'YOUR_EMAIL_1@example.com');
  assert.equal(a[2].value, 'YOUR_EMAIL_2@example.com');
  assert.equal(o.nodes[1].parameters.content, 'Ask YOUR_EMAIL_2@example.com, not you@example.com. Icon icon@2x.png.');
  assert.deepEqual(ruleIds(r), ['emails']);
});

// ---------------------------------------------------------------------------------------------------------------
// Rule: phones
// ---------------------------------------------------------------------------------------------------------------
test('rule phones: international and US formats, and fields named phone; dates, ids and versions stay', () => {
  const w = wf([set('P', [['phone', '612345678'], ['mobile', '+44 20 7946 0958'], ['order', '1700000000123'], ['when', '2026-12-19'], ['ver', '2.34.4']]),
    note('N', 'Call +34 612 345 678 or (415) 555-0132 or 415-555-0199. Server 192.168.100.200, build 2026-12-19T10:20:30+01:00.')]);
  const r = run(w);
  const o = JSON.parse(r.output);
  const a = o.nodes[0].parameters.assignments.assignments.map((x) => x.value);
  assert.equal(a[0], 'YOUR_PHONE_1');
  assert.equal(a[1], 'YOUR_PHONE_2');
  assert.equal(a[2], '1700000000123');
  assert.equal(a[3], '2026-12-19');
  assert.equal(a[4], '2.34.4');
  assert.equal(o.nodes[1].parameters.content, 'Call YOUR_PHONE_3 or YOUR_PHONE_4 or YOUR_PHONE_5. Server 192.168.100.200, build 2026-12-19T10:20:30+01:00.');
  assert.deepEqual(ruleIds(r), ['phones']);
});

// ---------------------------------------------------------------------------------------------------------------
// Rule: resource-ids
// ---------------------------------------------------------------------------------------------------------------
test('rule resource-ids: sheet ids, names and URLs are replaced; AI model names and gid stay', () => {
  const f = loadFixture('pindata');
  const r = redact(f.text, { pinData: 'keep' });
  const o = JSON.parse(r.output);
  const add = o.nodes.find((n) => n.name === 'Add row').parameters;
  assert.equal(add.documentId.value, 'YOUR_RESOURCE_ID_1');
  assert.equal(add.documentId.cachedResultName, 'YOUR_RESOURCE_NAME_1');
  assert.equal(add.documentId.cachedResultUrl, 'YOUR_RESOURCE_URL_1');
  assert.equal(add.documentId.__rl, true);
  assert.equal(add.documentId.mode, 'list');
  assert.equal(add.sheetName.value, 'gid=0');
  assert.ok(!r.output.includes(FAKE.SHEET_ID));
  const model = o.nodes.find((n) => n.name === 'OpenAI Chat Model').parameters.model;
  assert.equal(model.value, 'gpt-4o-mini');
  assert.equal(model.cachedResultName, 'gpt-4o-mini');
});

// ---------------------------------------------------------------------------------------------------------------
// Rule: pin-data
// ---------------------------------------------------------------------------------------------------------------
test('rule pin-data (values): structure and keys stay, text becomes [redacted], numbers 0, booleans and null stay', () => {
  const f = loadFixture('pindata');
  const r = redact(f.text, { pinData: 'values' });
  const o = JSON.parse(r.output);
  const item = o.pinData['Lead form'][0].json;
  assert.deepEqual(Object.keys(item), ['headers', 'body']);
  assert.deepEqual(Object.keys(item.body), ['name', 'email', 'phone', 'company', 'employees', 'newsletter', 'notes']);
  assert.equal(item.body.name, '[redacted]');
  assert.equal(item.body.email, '[redacted]');
  assert.equal(item.body.employees, 0);
  assert.equal(item.body.newsletter, true);
  assert.equal(item.body.notes, null);
  assert.ok(!r.output.includes('Northwind Supplies'));
  assert.ok(!r.output.includes('203.0.113.42'));
  assert.deepEqual(o.connections, f.data.connections);
  const pf = on(r, 'pin-data');
  assert.equal(pf.length, 1);
  assert.equal(pf[0].node, 'Lead form');
});

test('rule pin-data (remove): the pinData block is removed; (keep): data stays but emails and phones in it are still redacted', () => {
  const f = loadFixture('pindata');
  const gone = JSON.parse(redact(f.text, { pinData: 'remove' }).output);
  assert.ok(!('pinData' in gone));
  const kept = redact(f.text, { pinData: 'keep' });
  const o = JSON.parse(kept.output);
  assert.equal(o.pinData['Lead form'][0].json.body.company, 'Northwind Supplies');
  assert.ok(!kept.output.includes('maria.lopez@northwind-supplies.com'));
  assert.ok(!kept.output.includes('+34 612 345 678'));
  assert.deepEqual(on(kept, 'pin-data'), []);
});

test('pinData default is to hide values', () => {
  const r = redact(loadFixture('pindata').text);
  assert.equal(JSON.parse(r.output).pinData['Lead form'][0].json.body.name, '[redacted]');
});

// ---------------------------------------------------------------------------------------------------------------
// "Worth a look": long strings that were left in place
// ---------------------------------------------------------------------------------------------------------------
test('warnings: an unrecognised long random-looking string is listed, not changed', () => {
  const odd = 'q7XvB2nLk9Zt4WmP8sRc1YdGh6JfA3eU';
  const r = run(wf([node('n8n-nodes-base.noOp', 'Odd', { customField: odd })]));
  assert.ok(JSON.parse(r.output).nodes[0].parameters.customField === odd);
  const w = r.warnings.find((x) => x.type === 'possible-secret');
  assert.ok(w && w.node === 'Odd' && w.path === 'parameters.customField');
  assert.ok(!JSON.stringify(r.warnings).includes(odd));
});
