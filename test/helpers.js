'use strict';
// Test helpers. Fake secrets are assembled from parts when the tests run, so no file in this repository contains
// a string that looks like a live key (GitHub push protection and secret scanners would flag it).
const fs = require('node:fs');
const path = require('node:path');

const FAKE = {
  STRIPE_KEY: ['sk', 'live', 'q9Zf3KpLw82XhTb7NcVd4RjY'].join('_'),
  STRIPE_WHSEC: ['whsec', 'Wd5ZpA1eFu6JiO4Hk29sLmQ8vXr3'].join('_'),
  OPENAI_KEY: ['sk', 'proj', 'Hk29sLmQ8vXr3TgYb7NcWd5ZpA1eFu6JiO4'].join('-'),
  SLACK_BOT: ['xoxb', '2158203947', '8472910365', 'Qp7ZkV3mXr9TbLw2NcHd5YjE'].join('-'),
  GITHUB_PAT: ['ghp', 'R7kQ2mXv9LtZ4bNc8WdY3pHj6SfA1eUo5TgI'].join('_'),
  AWS_KEY: ['AKIA', 'Q7K2M9XV4LTZ8BNC'].join(''),
  GOOGLE_KEY: ['AIza', 'SyD7k2mXv9LtZ4bNc8WdY3pHj6SfA1eUo5T'].join(''),
  TELEGRAM_BOT: ['7381920465', 'AAHk29sLmQ8vXr3TgYb7NcWd5ZpA1eFu6Ji'].join(':'),
  JWT: ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9', 'eyJzdWIiOiI0MjQyIiwibmFtZSI6Ik1hcmlhIn0', 'Zk3VdXq9LtZ4bNc8WdY3pHj6SfA1eUo5TgIr7kQ2mXv'].join('.'),
  QUERY_KEY: 'Zk3VdXq9LtZ4bNc8WdY3pHj6SfA1',
  CLIENT_SECRET: 'c7Hk29sLmQ8vXr3TgYb7NcWd5ZpA1eFu',
  PASSWORD: 'Tr0ub4dor&3x!9',
  BASIC_B64: Buffer.from('billing-svc:Tr0ub4dor&3x!9').toString('base64'),
  SLACK_HOOK_PATH: 'T0K2M9XV4/B7L3ZP8NCQ/q9Zf3KpLw82XhTb7NcVd4RjY',
  DISCORD_HOOK: '1184729305618273645/Hk29sLmQ8vXr3TgYb7NcWd5ZpA1eFu6JiO4Qp7ZkV3mXr9TbLw2NcHd5YjE',
  PRIVATE_KEY: ['-----BEGIN PRIVATE KEY-----', 'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7', '-----END PRIVATE KEY-----'].join('\n'),
  WEBHOOK_UUID: 'f3a1c2d4-5b6e-4f70-8a91-b2c3d4e5f607',
  WEBHOOK_ID: '9b8a7c6d-1e2f-4a3b-8c4d-5e6f70819203',
  INSTANCE_ID: '3f6d1b9a7c2e5f48a0b1c2d3e4f5061728394a5b6c7d8e9f0a1b2c3d4e5f6a7b',
  CRED_ID_1: 'Kq7ZxT3mV9pLw2Rb',
  CRED_ID_2: 'Hd5YjEq9ZfK3pLwA',
  SHEET_ID: '1BxiMVs0XRA5nFMdKvBdBZjgmUUqptlbs74OgvE2upms',
};

function expand(text) {
  const used = new Set();
  const out = text.replace(/%%([A-Z0-9_]+)%%/g, (m, k) => {
    if (!(k in FAKE)) throw new Error('unknown fake token ' + k);
    used.add(k);
    // inside a JSON string: escape what JSON needs
    return JSON.stringify(FAKE[k]).slice(1, -1);
  });
  return { text: out, used: [...used].map((k) => FAKE[k]) };
}

function loadFixture(name) {
  const raw = fs.readFileSync(path.join(__dirname, 'fixtures', name + '.json'), 'utf8');
  const { text, used } = expand(raw);
  return { text, data: JSON.parse(text), secrets: used };
}

// small builders for inline workflows
let seq = 0;
function node(type, name, parameters, extra) {
  seq += 1;
  return Object.assign({ parameters: parameters || {}, id: '00000000-0000-4000-8000-' + String(seq).padStart(12, '0'), name, type, typeVersion: 1, position: [seq * 220, 0] }, extra || {});
}
function wf(nodes, extra) {
  const connections = {};
  for (let i = 0; i + 1 < nodes.length; i += 1) connections[nodes[i].name] = { main: [[{ node: nodes[i + 1].name, type: 'main', index: 0 }]] };
  return Object.assign({ name: 'Test workflow', nodes, connections, settings: { executionOrder: 'v1' } }, extra || {});
}
const http = (name, parameters, extra) => node('n8n-nodes-base.httpRequest', name, parameters, Object.assign({ typeVersion: 4.2 }, extra));
const code = (name, jsCode) => node('n8n-nodes-base.code', name, { jsCode }, { typeVersion: 2 });
const note = (name, content) => node('n8n-nodes-base.stickyNote', name, { content });
const set = (name, assignments) => node('n8n-nodes-base.set', name, { assignments: { assignments: assignments.map(([n, v, t], i) => ({ id: 'a' + i, name: n, value: v, type: t || 'string' })) }, options: {} }, { typeVersion: 3.4 });

function strings(x, acc) {
  acc = acc || [];
  if (typeof x === 'string') acc.push(x);
  else if (Array.isArray(x)) x.forEach((y) => strings(y, acc));
  else if (x && typeof x === 'object') Object.values(x).forEach((y) => strings(y, acc));
  return acc;
}

// What the shipped page and source may not contain: no network, no storage, no HTML injection, no dynamic code.
const FORBIDDEN = [/\bfetch\s*\(/, /XMLHttpRequest/, /WebSocket/, /sendBeacon/, /localStorage/, /sessionStorage/, /indexedDB/, /document\.cookie/, /\.innerHTML\b/, /\.outerHTML\b/, /insertAdjacentHTML/, /document\.write/, /\beval\s*\(/, /new Function/, /\bimport\s*\(/, /importScripts/, /navigator\.serviceWorker/, /window\.open/, /location\s*(\.href)?\s*=[^=]/];

module.exports = { FORBIDDEN, FAKE, expand, loadFixture, node, wf, http, code, note, set, strings };
