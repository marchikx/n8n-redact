/*! n8n-redact: removes secrets and private data from an n8n workflow JSON. Runs in the browser and in Node, no dependencies, no network. MIT. */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.N8nRedact = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var VERSION = '0.1.0';

  // The thirteen rules. `group` is only for the page; every rule can be switched off with options.rules[id] = false.
  var RULES = [
    { id: 'named-secrets', group: 'secrets', label: 'Values under secret-looking names', hint: 'Headers, query parameters, body fields and Set fields called Authorization, api_key, token, password, secret and similar.' },
    { id: 'bearer-basic', group: 'secrets', label: 'Bearer and Basic values', hint: 'The value after "Bearer" or "Basic" in any text.' },
    { id: 'token-formats', group: 'secrets', label: 'Known key formats', hint: 'Stripe, OpenAI, Slack, GitHub, AWS, Google, Telegram, JWT, SendGrid, private key blocks and a few more.' },
    { id: 'url-secrets', group: 'secrets', label: 'Passwords and keys inside URLs', hint: 'user:password@host, ?api_key=..., Slack, Discord, Zapier, Make, Teams and Telegram bot URLs.' },
    { id: 'text-assignments', group: 'secrets', label: 'Keys written inside text or code', hint: '"client_secret": "...", const apiKey = "...", DB_PASSWORD=... in JSON bodies, Code nodes and notes.' },
    { id: 'credentials', group: 'identity', label: 'Credential IDs and names', hint: 'n8n exports the id and name of each credential, never its secret.' },
    { id: 'webhook-paths', group: 'identity', label: 'Webhook paths and IDs', hint: 'The path of a Webhook node, webhookId, and the part after /webhook/ in a URL.' },
    { id: 'instance-url', group: 'identity', label: 'Your n8n address', hint: '*.n8n.cloud and any host that serves /webhook/ URLs.' },
    { id: 'instance-ids', group: 'identity', label: 'Instance and workflow IDs', hint: 'meta.instanceId, the workflow id, the error workflow and Execute Workflow targets.' },
    { id: 'resource-ids', group: 'identity', label: 'Sheet, base and channel IDs and names', hint: 'Resource locators such as a Google Sheets document id, its cached name and URL. AI model names stay.' },
    { id: 'emails', group: 'people', label: 'Email addresses', hint: 'Everywhere, including notes and credential names. example.com addresses stay.' },
    { id: 'phones', group: 'people', label: 'Phone numbers', hint: 'International (+34 612 345 678), US (415-555-0132) and fields called phone or mobile.' },
    { id: 'pin-data', group: 'data', label: 'Pinned data', hint: 'Test data saved inside the workflow. Choose to hide the values, remove it, or keep it.' },
  ];
  var RULE_LABEL = {};
  RULES.forEach(function (r) { RULE_LABEL[r.id] = r.label; });

  var PREFIX = {
    API_KEY: 'YOUR_API_KEY', TOKEN: 'YOUR_TOKEN', PASSWORD: 'YOUR_PASSWORD', SECRET: 'YOUR_SECRET', BASIC_AUTH: 'YOUR_BASIC_AUTH',
    PRIVATE_KEY: 'YOUR_PRIVATE_KEY', USER: 'YOUR_USER', WEBHOOK_SECRET: 'YOUR_WEBHOOK_SECRET', CREDENTIAL_ID: 'YOUR_CREDENTIAL_ID',
    CREDENTIAL_NAME: 'YOUR_CREDENTIAL_NAME', WEBHOOK_PATH: 'YOUR_WEBHOOK_PATH', WEBHOOK_ID: 'YOUR_WEBHOOK_ID', N8N_HOST: 'YOUR_N8N_HOST',
    INSTANCE_ID: 'YOUR_INSTANCE_ID', WORKFLOW_ID: 'YOUR_WORKFLOW_ID', RESOURCE_ID: 'YOUR_RESOURCE_ID', RESOURCE_NAME: 'YOUR_RESOURCE_NAME',
    RESOURCE_URL: 'YOUR_RESOURCE_URL', EMAIL: 'YOUR_EMAIL', PHONE: 'YOUR_PHONE',
  };
  var HIDDEN = '[redacted]';

  // ---------------------------------------------------------------------------------------------------------------
  // small helpers
  // ---------------------------------------------------------------------------------------------------------------
  function isObj(x) { return x !== null && typeof x === 'object' && !Array.isArray(x); }
  function has(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function isPlaceholder(s) { return /YOUR_[A-Z0-9_]+_\d+/.test(s) || s === HIDDEN; }
  // Values that are plainly a stand-in the author typed (whole value, letters only after the first word): leave them.
  // Anchored on purpose: a real secret that merely contains the word "example" must still be replaced.
  function isDummy(s) {
    return /^<[^<>]*>$/.test(s) || /^x{4,}$/i.test(s) || /^\*{3,}$/.test(s) || /^(true|false|null|undefined|none)$/i.test(s) ||
      /^(changeme|change_me|placeholder|dummy|redacted|example)$/i.test(s) ||
      /^(your|my)[_\- ][A-Za-z_\- ]{2,40}$/i.test(s) || /^(put|insert|replace|change|enter|add)[_\- ][A-Za-z_\- ]{2,60}$/i.test(s);
  }
  function isExpr(s) { return /\{\{|\$\{/.test(s); }
  function looksSecret(v) { return /\d/.test(v) || (/[a-z]/.test(v) && /[A-Z]/.test(v) && v.length >= 16); }
  function fmtPath(parts) {
    var out = '';
    for (var i = 0; i < parts.length; i++) {
      var p = parts[i];
      if (typeof p === 'number') out += '[' + p + ']';
      else if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(p)) out += (out ? '.' : '') + p;
      else out += '[' + JSON.stringify(p) + ']';
    }
    return out;
  }

  // ---------------------------------------------------------------------------------------------------------------
  // context: counters, the value -> placeholder map, findings, switches
  // ---------------------------------------------------------------------------------------------------------------
  function Ctx(opts) {
    this.opts = opts;
    this.counters = {};
    this.map = Object.create(null);     // original value -> placeholder (one value, one placeholder, everywhere)
    this.sweepList = [];                // values found by structured rules, to be replaced everywhere else too
    this.findings = [];
    this.index = Object.create(null);
    this.warnings = [];
    this.node = '(workflow)';
    this.type = '';
  }
  Ctx.prototype.on = function (id) { return this.opts.rules[id] !== false; };
  Ctx.prototype.next = function (cat) { this.counters[cat] = (this.counters[cat] || 0) + 1; return this.counters[cat]; };
  Ctx.prototype.place = function (cat, value, rule) {
    var key = cat === 'EMAIL' ? value.toLowerCase() : cat === 'PHONE' ? value.replace(/\D/g, '') : value;
    if (this.map[key] !== undefined) return this.map[key];
    var n = this.next(cat);
    var ph = cat === 'EMAIL' ? PREFIX.EMAIL + '_' + n + '@example.com' : PREFIX[cat] + '_' + n;
    this.map[key] = ph;
    if (cat !== 'EMAIL' && cat !== 'PHONE') this.sweepList.push({ value: value, ph: ph, cat: cat, rule: rule });
    return ph;
  };
  Ctx.prototype.record = function (rule, parts, ph, node) {
    var nodeName = node || this.node, path = fmtPath(parts);
    var key = nodeName + '\u0000' + rule + '\u0000' + path;
    var f = this.index[key];
    if (f) { f.count += 1; if (f.placeholders.indexOf(ph) < 0 && f.placeholders.length < 8) f.placeholders.push(ph); return; }
    f = { rule: rule, label: RULE_LABEL[rule], node: nodeName, path: path, placeholders: [ph], count: 1 };
    this.index[key] = f; this.findings.push(f);
  };
  Ctx.prototype.warn = function (w) { this.warnings.push(w); };

  // ---------------------------------------------------------------------------------------------------------------
  // names that mean "secret"
  // ---------------------------------------------------------------------------------------------------------------
  function nameCat(name, loose) {
    var n = String(name).toLowerCase().replace(/[^a-z0-9]/g, '');
    if (!n || n.length > 60) return null;
    var e = function (s) { return n.length >= s.length && n.slice(n.length - s.length) === s; };
    if (n === 'pwd' || n === 'pass' || e('password') || e('passwd') || e('passphrase')) return 'PASSWORD';
    if (e('secret') || e('secretkey') || e('privatekey') || e('signingkey') || e('encryptionkey') || e('signature') || n.indexOf('secretaccesskey') >= 0) return 'SECRET';
    if (e('token') || n === 'authorization' || n === 'proxyauthorization' || n === 'bearer' || n === 'jwt' || n === 'cookie' || n === 'setcookie' || e('sessionid')) return 'TOKEN';
    if (e('apikey') || e('accesskey') || e('subscriptionkey') || e('authkey') || e('licensekey') || n === 'appkey') return 'API_KEY';
    if (loose && (n === 'key' || n === 'auth' || n === 'sig' || n === 'apikeyvalue')) return n === 'auth' ? 'TOKEN' : n === 'sig' ? 'SECRET' : 'API_KEY';
    return null;
  }
  function isPhoneName(name) { return /^(phone|mobile|tel|telephone|cell|cellphone|whatsapp|fax)(number|no|num)?$/.test(String(name).toLowerCase().replace(/[^a-z0-9]/g, '')); }

  // Replace the literal secret in `value`; keep a leading "=", and a scheme word such as "Bearer ".
  function replaceNamed(ctx, rule, value, cat, parts) {
    var lead = value.charAt(0) === '=' ? '=' : '';
    var v = lead ? value.slice(1) : value;
    if (!v || isExpr(v) || isPlaceholder(v) || isDummy(v) || /^(Bearer|Basic|Token|Digest)$/i.test(v)) return null;
    var scheme = '', secret = v, m = /^(Bearer|Basic|Token|Digest)[ \t]+([\s\S]+)$/i.exec(v);
    if (m) {
      scheme = v.slice(0, v.length - m[2].length);
      secret = m[2];
      if (isExpr(secret) || isPlaceholder(secret) || isDummy(secret)) return null;
      if (/^basic$/i.test(m[1])) cat = 'BASIC_AUTH'; else if (/^bearer$/i.test(m[1])) cat = 'TOKEN';
    }
    var ph = ctx.place(cat, secret, rule);
    ctx.record(rule, parts, ph);
    return lead + scheme + ph;
  }

  // ---------------------------------------------------------------------------------------------------------------
  // text rules: applied to every string
  // ---------------------------------------------------------------------------------------------------------------
  var RX_USERINFO = /\b([a-z][a-z0-9+.\-]*:\/\/)([^\/\s:@"'<>{}\\]+):([^\/\s@"'<>{}\\]+)@/gi;
  var RX_QS = /([?&;])([A-Za-z0-9_.\-]{2,40})=([^&#\s"'<>\\]+)/g;
  var HOOKS = [
    { rx: /(https:\/\/hooks\.slack\.com\/(?:services|triggers|workflows)\/)([A-Za-z0-9\/_-]{8,})/g, cat: 'WEBHOOK_SECRET' },
    { rx: /(https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/)(\d+\/[A-Za-z0-9._-]{20,})/g, cat: 'WEBHOOK_SECRET' },
    { rx: /(https:\/\/hooks\.zapier\.com\/hooks\/catch\/)(\d+\/[A-Za-z0-9]+)/g, cat: 'WEBHOOK_SECRET' },
    { rx: /(https:\/\/hook\.[a-z0-9.]*make\.com\/)([A-Za-z0-9]{16,})/g, cat: 'WEBHOOK_SECRET' },
    { rx: /(https:\/\/[a-z0-9-]+\.webhook\.office\.com\/webhook[a-z0-9]*\/)([A-Za-z0-9@\-\/_.]{16,})/g, cat: 'WEBHOOK_SECRET' },
    { rx: /(https:\/\/api\.telegram\.org\/(?:file\/)?bot)(\d{6,}:[A-Za-z0-9_-]{30,})/g, cat: 'TOKEN' },
  ];

  function urlSecrets(ctx, s, parts) {
    s = s.replace(RX_USERINFO, function (m, scheme, user, pass) {
      if (isPlaceholder(user) || isPlaceholder(pass) || isDummy(pass)) return m;
      var u = ctx.place('USER', user, 'url-secrets'), p = ctx.place('PASSWORD', pass, 'url-secrets');
      ctx.record('url-secrets', parts, p);
      return scheme + u + ':' + p + '@';
    });
    s = s.replace(RX_QS, function (m, sep, name, val) {
      var cat = nameCat(name, true);
      if (!cat || isExpr(val) || isPlaceholder(val) || isDummy(val)) return m;
      var ph = ctx.place(cat, val, 'url-secrets');
      ctx.record('url-secrets', parts, ph);
      return sep + name + '=' + ph;
    });
    HOOKS.forEach(function (h) {
      s = s.replace(h.rx, function (m, head, secret) {
        if (isPlaceholder(secret)) return m;
        var ph = ctx.place(h.cat, secret, 'url-secrets');
        ctx.record('url-secrets', parts, ph);
        return head + ph;
      });
    });
    return s;
  }

  var RX_BB = /\b(Bearer|Basic)([ \t]+)([A-Za-z0-9._~+\/=-]{8,})/gi;
  function bearerBasic(ctx, s, parts) {
    return s.replace(RX_BB, function (m, scheme, gap, tok) {
      if (isPlaceholder(tok) || isDummy(tok) || !looksSecret(tok)) return m;
      var ph = ctx.place(/^basic$/i.test(scheme) ? 'BASIC_AUTH' : 'TOKEN', tok, 'bearer-basic');
      ctx.record('bearer-basic', parts, ph);
      return scheme + gap + ph;
    });
  }

  var FORMATS = [
    { rx: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, cat: 'PRIVATE_KEY' },
    { rx: /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}/g, cat: 'API_KEY' },
    { rx: /\bwhsec_[A-Za-z0-9]{16,}/g, cat: 'SECRET' },
    { rx: /\bsk-[A-Za-z0-9_-]{20,}/g, cat: 'API_KEY' },
    { rx: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|glpat-[A-Za-z0-9_-]{20,})/g, cat: 'API_KEY' },
    { rx: /\bxox[abprs]-[A-Za-z0-9-]{10,}/g, cat: 'TOKEN' },
    { rx: /\bxapp-[A-Za-z0-9-]{10,}/g, cat: 'TOKEN' },
    { rx: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g, cat: 'API_KEY' },
    { rx: /\bAIza[0-9A-Za-z_-]{35}/g, cat: 'API_KEY' },
    { rx: /\bya29\.[0-9A-Za-z_-]{20,}/g, cat: 'TOKEN' },
    { rx: /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g, cat: 'TOKEN' },
    { rx: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, cat: 'TOKEN' },
    { rx: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g, cat: 'API_KEY' },
    { rx: /\b(?:secret_[A-Za-z0-9]{40,}|ntn_[A-Za-z0-9]{30,})/g, cat: 'API_KEY' },
    { rx: /\bpat[A-Za-z0-9]{14}\.[a-f0-9]{64}/g, cat: 'API_KEY' },
    { rx: /\bhf_[A-Za-z0-9]{30,}/g, cat: 'API_KEY' },
    { rx: /\b[a-f0-9]{32}-us\d{1,2}\b/g, cat: 'API_KEY' },
    { rx: /\bshp(?:at|ss|ca|pa)_[a-f0-9]{32}/g, cat: 'API_KEY' },
    { rx: /\bnpm_[A-Za-z0-9]{36}/g, cat: 'API_KEY' },
  ];
  function tokenFormats(ctx, s, parts) {
    FORMATS.forEach(function (f) {
      s = s.replace(f.rx, function (m) {
        if (isPlaceholder(m)) return m;
        var ph = ctx.place(f.cat, m, 'token-formats');
        ctx.record('token-formats', parts, ph);
        return ph;
      });
    });
    return s;
  }

  var RX_QUOTED = /(["'`]?)([A-Za-z_][A-Za-z0-9_.\-]{1,40})\1(\s*[:=]\s*)(["'`])((?:\\.|(?!\4)[^\\\r\n]){4,300}?)\4/g;
  var RX_ENV = /\b([A-Za-z][A-Za-z0-9_]{2,40})=([^\s&"'`;<>]{6,})/g;
  function textAssignments(ctx, s, parts) {
    s = s.replace(RX_QUOTED, function (m, q1, name, sep, q2, val) {
      var cat = nameCat(name, false);
      if (!cat) return m;
      var nv = replaceNamed(ctx, 'text-assignments', val, cat, parts);
      return nv === null ? m : q1 + name + q1 + sep + q2 + nv + q2;
    });
    s = s.replace(RX_ENV, function (m, name, val) {
      var cat = nameCat(name, false);
      if (!cat) return m;
      var nv = replaceNamed(ctx, 'text-assignments', val, cat, parts);
      return nv === null ? m : name + '=' + nv;
    });
    return s;
  }

  // A bare IPv4 address is reserved (left alone) only when it is private, loopback, link-local, documentation or not a
  // server address at all; the public IP of a self-hosted n8n in a webhook URL is replaced like any other host.
  function isReservedIpv4(a, b, c) {
    return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) ||
      (a === 169 && b === 254) || (a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113);
  }
  function isReservedHost(h) {
    h = h.toLowerCase();
    var ip = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
    if (ip) return isReservedIpv4(+ip[1], +ip[2], +ip[3]);
    return !/[a-z]/.test(h.replace(/\./g, '')) || h === 'localhost' || /(^|\.)(localhost|test|invalid|example|local|internal)$/.test(h) ||
      /(^|\.)example\.(com|org|net)$/.test(h) || h === 'host.docker.internal' || /^your_/i.test(h);
  }
  var RX_HOOKURL = /\b(https?:\/\/)([A-Za-z0-9.\-]+)(:\d+)?(\/(?:webhook|webhook-test|webhook-waiting)\/)([^\s"'<>?#{}]+)?/gi;
  var RX_CLOUD = /\b(https?:\/\/)([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.n8n\.cloud)\b/gi;
  function n8nUrls(ctx, s, parts) {
    s = s.replace(RX_HOOKURL, function (m, scheme, host, port, mid, tail) {
      var h = host, t = tail || '';
      if (ctx.on('instance-url') && !isReservedHost(host) && !/^(docs|community|www)\./i.test(host)) {
        h = ctx.place('N8N_HOST', host, 'instance-url');
        ctx.record('instance-url', parts, h);
        port = '';
      }
      if (ctx.on('webhook-paths') && t && !isPlaceholder(t) && !isExpr(t)) {
        t = ctx.place('WEBHOOK_PATH', t, 'webhook-paths');
        ctx.record('webhook-paths', parts, t);
      }
      return scheme + h + (port || '') + mid + t;
    });
    if (ctx.on('instance-url')) {
      s = s.replace(RX_CLOUD, function (m, scheme, host) {
        if (/^(app|www|docs|community|n8n)\.n8n\.cloud$|^n8n\.cloud$/i.test(host)) return m;
        var ph = ctx.place('N8N_HOST', host, 'instance-url');
        ctx.record('instance-url', parts, ph);
        return scheme + ph;
      });
    }
    return s;
  }

  var FILE_EXT = /^(png|jpe?g|gif|svg|webp|css|js|json|ts|map|ico|woff2?|ttf|mp4|pdf)$/i;
  var RX_EMAIL = /[A-Za-z0-9][A-Za-z0-9._%+\-]*@[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,24}/g;
  function emailOk(m) {
    var at = m.lastIndexOf('@'), local = m.slice(0, at), domain = m.slice(at + 1).toLowerCase();
    if (isPlaceholder(local)) return false;
    if (/(^|\.)example\.(com|org|net)$/.test(domain) || /\.(test|invalid|localhost|example)$/.test(domain)) return false;
    if (FILE_EXT.test(domain.slice(domain.lastIndexOf('.') + 1))) return false;
    return true;
  }
  function emails(ctx, s, parts) {
    return s.replace(RX_EMAIL, function (m) {
      if (!emailOk(m)) return m;
      var ph = ctx.place('EMAIL', m, 'emails');
      ctx.record('emails', parts, ph);
      return ph;
    });
  }

  var RX_PHONE_INTL = /\+\d[\d ()\-.]{6,18}\d/g;
  var RX_PHONE_US = /(^|[^\w.\-])(\(?\d{3}\)?[ .\-]\d{3}[ .\-]\d{4})(?![\w\-])/g;
  function digits(s) { return s.replace(/\D/g, ''); }
  function phones(ctx, s, parts) {
    s = s.replace(RX_PHONE_INTL, function (m, off, str) {
      var d = digits(m).length;
      if (d < 8 || d > 15 || (off > 0 && /[\w.]/.test(str.charAt(off - 1)))) return m;
      var ph = ctx.place('PHONE', m, 'phones');
      ctx.record('phones', parts, ph);
      return ph;
    });
    s = s.replace(RX_PHONE_US, function (m, pre, num) {
      var ph = ctx.place('PHONE', num, 'phones');
      ctx.record('phones', parts, ph);
      return pre + ph;
    });
    return s;
  }

  function textRules(ctx, s, parts) {
    if (s.length < 4) return s;
    if (ctx.on('url-secrets')) s = urlSecrets(ctx, s, parts);
    if (ctx.on('bearer-basic')) s = bearerBasic(ctx, s, parts);
    if (ctx.on('token-formats')) s = tokenFormats(ctx, s, parts);
    if (ctx.on('text-assignments')) s = textAssignments(ctx, s, parts);
    if (ctx.on('instance-url') || ctx.on('webhook-paths')) s = n8nUrls(ctx, s, parts);
    if (ctx.on('emails')) s = emails(ctx, s, parts);
    if (ctx.on('phones')) s = phones(ctx, s, parts);
    return s;
  }

  // ---------------------------------------------------------------------------------------------------------------
  // structure walk
  // ---------------------------------------------------------------------------------------------------------------
  var MODEL_NODE = /langchain|openai|anthropic|ollama|mistral|gemini|groq|deepseek|cohere|huggingface/i;
  var MODEL_VALUE = /^(gpt|o\d|claude|gemini|llama|mistral|text-|davinci|dall-e|whisper|tts|command|deepseek|qwen|gemma|phi|grok|chatgpt|sonar|ft:)/i;

  function handleResourceLocator(ctx, o, parts) {
    var isWf = /executeWorkflow$/i.test(ctx.type) && parts[parts.length - 1] === 'workflowId';
    var modelish = MODEL_NODE.test(ctx.type) || (typeof o.value === 'string' && MODEL_VALUE.test(o.value));
    if (typeof o.value === 'string' && o.value && !isExpr(o.value) && !isPlaceholder(o.value)) {
      if (isWf && ctx.on('instance-ids')) {
        var w = ctx.place('WORKFLOW_ID', o.value, 'instance-ids');
        ctx.record('instance-ids', parts.concat('value'), w);
        o.value = w;
      } else if (!isWf && !modelish && ctx.on('resource-ids') && !/^gid=\d+$/.test(o.value) && o.value.length >= 4) {
        var r = ctx.place('RESOURCE_ID', o.value, 'resource-ids');
        ctx.record('resource-ids', parts.concat('value'), r);
        o.value = r;
      }
    }
    if (ctx.on('resource-ids') && !modelish) {
      if (typeof o.cachedResultName === 'string' && o.cachedResultName && !isPlaceholder(o.cachedResultName)) {
        var n = ctx.place('RESOURCE_NAME', o.cachedResultName, 'resource-ids');
        ctx.record('resource-ids', parts.concat('cachedResultName'), n);
        o.cachedResultName = n;
      }
      if (typeof o.cachedResultUrl === 'string' && o.cachedResultUrl && !isPlaceholder(o.cachedResultUrl)) {
        var u = ctx.place('RESOURCE_URL', o.cachedResultUrl, 'resource-ids');
        ctx.record('resource-ids', parts.concat('cachedResultUrl'), u);
        o.cachedResultUrl = u;
      }
    }
  }

  // Object keys are never rewritten (that could merge two keys or break a reference), but a key that looks private is flagged.
  function keyWarning(ctx, key, parts) {
    if (key.length < 6 || ctx.keyWarned > 8) return;
    var hit = key.replace(RX_EMAIL, function (m) { return emailOk(m) ? '\u0001' : m; }).indexOf('\u0001') >= 0 ||
      FORMATS.some(function (f) { f.rx.lastIndex = 0; return f.rx.test(key); });
    if (!hit) return;
    ctx.keyWarned = (ctx.keyWarned || 0) + 1;
    ctx.warn({ type: 'private-key-name', node: ctx.node, path: fmtPath(parts), message: 'A field name here looks like an email address or a key. Field names are not changed. Check it by hand.' });
  }

  function visit(ctx, parent, key, parts) {
    var v = parent[key];
    if (typeof v === 'string') { parent[key] = textRules(ctx, v, parts); return; }
    if (Array.isArray(v)) { for (var i = 0; i < v.length; i++) visit(ctx, v, i, parts.concat(i)); return; }
    if (isObj(v)) visitObject(ctx, v, parts);
  }

  function visitObject(ctx, o, parts) {
    var handled = Object.create(null);
    if (o.__rl === true) {
      handleResourceLocator(ctx, o, parts);
      handled.value = handled.cachedResultName = handled.cachedResultUrl = true;
    }
    // {name, value} pairs: HTTP headers/query/body parameters, Set fields, response headers
    if (typeof o.name === 'string' && typeof o.value === 'string' && !handled.value) {
      var where = parts.join('.');
      var loose = /header|query|body|form|param/i.test(where);
      var cat = nameCat(o.name, loose);
      var vp = parts.concat('value');
      if (cat && ctx.on('named-secrets')) {
        var nv = replaceNamed(ctx, 'named-secrets', o.value, cat, vp);
        if (nv !== null) { o.value = nv; handled.value = true; }
      }
      if (!handled.value && ctx.on('phones') && isPhoneName(o.name) && /^[+\d][\d\s().\-]{6,}$/.test(o.value) && digits(o.value).length >= 7) {
        var ph = ctx.place('PHONE', o.value, 'phones');
        ctx.record('phones', vp, ph);
        o.value = ph; handled.value = true;
      }
    }
    var keys = Object.keys(o);
    for (var i = 0; i < keys.length; i++) {
      var k = keys[i];
      keyWarning(ctx, k, parts);
      if (handled[k]) continue;
      var val = o[k];
      if (typeof val === 'string' && val !== '' && k !== 'name' && k !== 'value') {
        var c = ctx.on('named-secrets') ? nameCat(k, false) : null;
        if (c) {
          var r = replaceNamed(ctx, 'named-secrets', val, c, parts.concat(k));
          if (r !== null) { o[k] = r; continue; }
        }
        if (ctx.on('phones') && isPhoneName(k) && /^[+\d][\d\s().\-]{6,}$/.test(val) && digits(val).length >= 7) {
          var p2 = ctx.place('PHONE', val, 'phones');
          ctx.record('phones', parts.concat(k), p2);
          o[k] = p2; continue;
        }
      }
      visit(ctx, o, k, parts.concat(k));
    }
  }

  function setPlaceholder(ctx, obj, key, cat, rule, parts) {
    var v = obj[key];
    if (typeof v !== 'string' || !v || isExpr(v) || isPlaceholder(v)) return false;
    var ph = ctx.place(cat, v, rule);
    ctx.record(rule, parts, ph);
    obj[key] = ph;
    return true;
  }

  var NODE_SKIP = Object.create(null);
  ['name', 'id', 'type', 'typeVersion', 'position'].forEach(function (k) { NODE_SKIP[k] = 1; });
  function processNode(ctx, node, index) {
    if (!isObj(node)) return;
    ctx.node = typeof node.name === 'string' && node.name ? node.name : '(node ' + (index + 1) + ')';
    ctx.type = typeof node.type === 'string' ? node.type : '';
    nodeNameWarning(ctx, node.name);

    if (ctx.on('credentials') && isObj(node.credentials)) {
      Object.keys(node.credentials).forEach(function (t) {
        var c = node.credentials[t];
        if (!isObj(c)) return;
        setPlaceholder(ctx, c, 'id', 'CREDENTIAL_ID', 'credentials', ['credentials', t, 'id']);
        setPlaceholder(ctx, c, 'name', 'CREDENTIAL_NAME', 'credentials', ['credentials', t, 'name']);
      });
    }
    if (ctx.on('webhook-paths')) {
      var params = isObj(node.parameters) ? node.parameters : null;
      if (params && /webhook|formtrigger|chattrigger|mcptrigger/i.test(ctx.type)) setPlaceholder(ctx, params, 'path', 'WEBHOOK_PATH', 'webhook-paths', ['parameters', 'path']);
      if (params && /\.wait$/i.test(ctx.type)) setPlaceholder(ctx, params, 'webhookSuffix', 'WEBHOOK_PATH', 'webhook-paths', ['parameters', 'webhookSuffix']);
      setPlaceholder(ctx, node, 'webhookId', 'WEBHOOK_ID', 'webhook-paths', ['webhookId']);
    }
    Object.keys(node).forEach(function (k) {
      if (NODE_SKIP[k] || k === 'credentials' && ctx.on('credentials')) return;
      visit(ctx, node, k, [k]);
    });
  }

  function nodeNameWarning(ctx, name) {
    if (typeof name !== 'string' || !name) return;
    var risky = name.replace(RX_EMAIL, function (m) { return emailOk(m) ? '\u0001' : m; }).indexOf('\u0001') >= 0 ||
      /\+\d[\d ()\-.]{6,18}\d/.test(name) || FORMATS.some(function (f) { f.rx.lastIndex = 0; return f.rx.test(name); });
    if (risky) ctx.warn({ type: 'node-name-private', node: name, message: 'This node name looks private. Names are not changed, because connections use them. Rename the node in n8n if it matters.' });
  }

  function hideValues(x, counter) {
    if (typeof x === 'string') { if (x === '' || x === HIDDEN) return x; counter.n += 1; return HIDDEN; }
    if (typeof x === 'number') { if (x === 0) return x; counter.n += 1; return 0; }
    if (Array.isArray(x)) return x.map(function (y) { return hideValues(y, counter); });
    if (isObj(x)) { var o = {}; Object.keys(x).forEach(function (k) { o[k] = hideValues(x[k], counter); }); return o; }
    return x;
  }

  function processPinData(ctx, wf) {
    if (!has(wf, 'pinData')) return;
    var mode = ctx.opts.pinData;
    if (!ctx.on('pin-data')) mode = 'keep';
    if (mode === 'remove') {
      ctx.record('pin-data', ['pinData'], '(removed)', '(workflow)');
      delete wf.pinData;
      return;
    }
    if (mode === 'values') {
      if (isObj(wf.pinData)) {
        Object.keys(wf.pinData).forEach(function (nodeName) {
          var c = { n: 0 };
          wf.pinData[nodeName] = hideValues(wf.pinData[nodeName], c);
          if (c.n > 0) { ctx.record('pin-data', ['pinData'], HIDDEN, nodeName); ctx.findings[ctx.findings.length - 1].count = c.n; }
        });
      } else {
        // an unexpected shape (array, text, number) must not reach the output untouched
        var c2 = { n: 0 };
        wf.pinData = hideValues(wf.pinData, c2);
        if (c2.n > 0) { ctx.record('pin-data', ['pinData'], HIDDEN, '(workflow)'); ctx.findings[ctx.findings.length - 1].count = c2.n; }
      }
      return;
    }
    // keep: ordinary rules still apply to what is inside
    if (isObj(wf.pinData)) {
      Object.keys(wf.pinData).forEach(function (nodeName) { ctx.node = nodeName; ctx.type = ''; visit(ctx, wf.pinData, nodeName, ['pinData']); });
      ctx.node = '(workflow)';
    } else {
      visit(ctx, wf, 'pinData', ['pinData']);
    }
  }

  function processWorkflow(ctx, wf) {
    if (!isObj(wf)) return;
    var isWf = Array.isArray(wf.nodes);
    ctx.node = '(workflow)'; ctx.type = '';
    if (ctx.on('instance-ids')) {
      if (isWf) setPlaceholder(ctx, wf, 'id', 'WORKFLOW_ID', 'instance-ids', ['id']);
      if (isObj(wf.meta)) setPlaceholder(ctx, wf.meta, 'instanceId', 'INSTANCE_ID', 'instance-ids', ['meta', 'instanceId']);
      if (isObj(wf.settings)) setPlaceholder(ctx, wf.settings, 'errorWorkflow', 'WORKFLOW_ID', 'instance-ids', ['settings', 'errorWorkflow']);
    }
    if (isWf) wf.nodes.forEach(function (n, i) { processNode(ctx, n, i); });
    ctx.node = '(workflow)'; ctx.type = '';
    processPinData(ctx, wf);
    ctx.node = '(workflow)'; ctx.type = '';
    Object.keys(wf).forEach(function (k) {
      if (k === 'nodes' && isWf || k === 'connections' || k === 'pinData' || k === 'id' && isWf || k === 'versionId') return;
      visit(ctx, wf, k, [k]);
    });
  }

  // A secret found by a structured rule is replaced everywhere else it appears as well.
  function sweepable(it) {
    var v = it.value;
    // Names are only swept when they are distinctive (several words or long): a tab called "Orders" must not rewrite every "Orders" in the file.
    if (it.cat === 'CREDENTIAL_NAME' || it.cat === 'RESOURCE_NAME') return v.length >= 12 || (/\s/.test(v) && v.length >= 8);
    if (it.cat === 'WEBHOOK_PATH') return v.length >= 12 && looksSecret(v);
    if (it.cat === 'N8N_HOST') return v.length >= 8;
    return v.length >= 8 && (/\d/.test(v) || (/[a-z]/.test(v) && /[A-Z]/.test(v)));
  }
  function replaceBounded(s, needle, rep) {
    var out = '', from = 0, i;
    while ((i = s.indexOf(needle, from)) >= 0) {
      var before = i > 0 ? s.charAt(i - 1) : '', after = s.charAt(i + needle.length);
      if (/[A-Za-z0-9_]/.test(before) || /[A-Za-z0-9_]/.test(after)) { out += s.slice(from, i + needle.length); }
      else out += s.slice(from, i) + rep;
      from = i + needle.length;
    }
    return out + s.slice(from);
  }
  function sweepWalk(ctx, items, parent, key, parts, skip) {
    var v = parent[key];
    if (typeof v === 'string') {
      var s = v;
      for (var i = 0; i < items.length; i++) {
        if (s.indexOf(items[i].value) < 0) continue;
        var t = replaceBounded(s, items[i].value, items[i].ph);
        if (t !== s) { ctx.record(items[i].rule, parts, items[i].ph); s = t; }
      }
      parent[key] = s;
    } else if (Array.isArray(v)) {
      for (var j = 0; j < v.length; j++) sweepWalk(ctx, items, v, j, parts.concat(j), false);
    } else if (isObj(v)) {
      Object.keys(v).forEach(function (k) {
        if (skip && (NODE_SKIP[k])) return;
        sweepWalk(ctx, items, v, k, parts.concat(k), false);
      });
    }
  }
  function sweep(ctx, data) {
    var items = ctx.sweepList.filter(sweepable).sort(function (a, b) { return b.value.length - a.value.length; });
    if (!items.length) return;
    var list = Array.isArray(data) ? data : [data];
    list.forEach(function (wf) {
      if (!isObj(wf)) return;
      if (Array.isArray(wf.nodes)) wf.nodes.forEach(function (n, i) {
        if (!isObj(n)) return;
        ctx.node = typeof n.name === 'string' && n.name ? n.name : '(node ' + (i + 1) + ')';
        Object.keys(n).forEach(function (k) { if (!NODE_SKIP[k]) sweepWalk(ctx, items, n, k, [k], false); });
      });
      ctx.node = '(workflow)';
      Object.keys(wf).forEach(function (k) {
        if (k === 'nodes' || k === 'connections' || k === 'id' || k === 'versionId') return;
        if (k === 'pinData' && isObj(wf.pinData) && ctx.opts.pinData !== 'keep') return;
        if (k === 'pinData') {
          if (isObj(wf.pinData)) { Object.keys(wf.pinData).forEach(function (nn) { ctx.node = nn; sweepWalk(ctx, items, wf.pinData, nn, ['pinData'], false); }); ctx.node = '(workflow)'; }
          else sweepWalk(ctx, items, wf, 'pinData', ['pinData'], false);
          return;
        }
        sweepWalk(ctx, items, wf, k, [k], false);
      });
    });
  }

  // Long random-looking strings that no rule recognised: listed for a human look, never changed.
  var UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  function lookWalk(ctx, parent, key, parts, found) {
    var v = parent[key];
    if (typeof v === 'string') {
      if (key === 'id' || key === 'versionId') return;
      var re = /[A-Za-z0-9_\-]{24,}/g, m;
      while ((m = re.exec(v))) {
        var t = m[0];
        if (UUID.test(t) || isPlaceholder(t) || !/\d/.test(t) || !/[A-Za-z]/.test(t) || /^n8n-nodes/.test(t) || /^[A-Za-z]+-[A-Za-z]+(-[A-Za-z]+)+$/.test(t)) continue;
        found.push({ path: fmtPath(parts), length: t.length });
        break;
      }
    } else if (Array.isArray(v)) v.forEach(function (_, i) { lookWalk(ctx, v, i, parts.concat(i), found); });
    else if (isObj(v)) Object.keys(v).forEach(function (k) { lookWalk(ctx, v, k, parts.concat(k), found); });
  }
  function worthALook(ctx, data) {
    var shown = 0, extra = 0;
    (Array.isArray(data) ? data : [data]).forEach(function (wf) {
      if (!isObj(wf)) return;
      var scan = function (nodeName, holder, key, parts) {
        var found = [];
        lookWalk(ctx, holder, key, parts, found);
        found.forEach(function (f) {
          if (shown < 12) { ctx.warn({ type: 'possible-secret', node: nodeName, path: f.path, length: f.length, message: 'A long random-looking string was left as it is. Check it by hand.' }); shown += 1; } else extra += 1;
        });
      };
      if (Array.isArray(wf.nodes)) wf.nodes.forEach(function (n, i) {
        if (!isObj(n)) return;
        var nm = typeof n.name === 'string' && n.name ? n.name : '(node ' + (i + 1) + ')';
        Object.keys(n).forEach(function (k) { if (!NODE_SKIP[k]) scan(nm, n, k, [k]); });
      });
      Object.keys(wf).forEach(function (k) {
        if (k === 'nodes' || k === 'connections' || k === 'pinData' || k === 'name' || k === 'id' || k === 'versionId') return;
        scan('(workflow)', wf, k, [k]);
      });
    });
    if (extra) ctx.warn({ type: 'possible-secret-more', node: '(workflow)', path: '', message: extra + ' more long strings were left as they are.' });
  }

  // ---------------------------------------------------------------------------------------------------------------
  // input
  // ---------------------------------------------------------------------------------------------------------------
  function stripFence(text) {
    var m = /^\s*```[A-Za-z]*[ \t]*\r?\n([\s\S]*?)\r?\n?```\s*$/.exec(text);
    return m ? m[1] : text;
  }
  function parseInput(input) {
    if (typeof input !== 'string') {
      try { return { ok: true, data: JSON.parse(JSON.stringify(input)), text: JSON.stringify(input) }; }
      catch (e) { return { ok: false, error: { message: 'That is not valid JSON data.' } }; }
    }
    var text = stripFence(input.replace(/^\uFEFF/, '')).trim();
    if (!text) return { ok: false, error: { message: 'Paste a workflow JSON first. In n8n: select the nodes, copy with Ctrl+C, paste here. Or use Download in the workflow menu.' } };
    try { return { ok: true, data: JSON.parse(text), text: text }; }
    catch (e) {
      var msg = String(e && e.message || e), pos = /position (\d+)/.exec(msg), line = null, col = null;
      if (pos) { var before = text.slice(0, Number(pos[1])); line = before.split('\n').length; col = before.length - before.lastIndexOf('\n'); }
      return { ok: false, error: { message: 'This is not valid JSON' + (line ? ' (line ' + line + ', column ' + col + ')' : '') + '. Copy the whole workflow, from the first { to the last }. ' + msg, line: line, column: col } };
    }
  }

  function normalizeOptions(o) {
    o = o || {};
    var mode = o.pinData === 'remove' || o.pinData === 'keep' ? o.pinData : 'values';
    return { pinData: mode, rules: isObj(o.rules) ? o.rules : {}, indent: typeof o.indent === 'number' ? o.indent : 2 };
  }

  function redact(input, options) {
    var parsed = parseInput(input);
    if (!parsed.ok) return { ok: false, error: parsed.error, findings: [], warnings: [], summary: { total: 0, byRule: {} } };
    var opts = normalizeOptions(options), ctx = new Ctx(opts), data = parsed.data;
    var list = Array.isArray(data) ? data : [data];

    var looksLikeWorkflow = list.length > 0 && list.every(function (w) { return isObj(w) && Array.isArray(w.nodes); });
    if (!looksLikeWorkflow) ctx.warn({ type: 'not-workflow', node: '(workflow)', message: 'This does not look like an n8n workflow (no "nodes" list). The general rules were still applied.' });
    if (/[:\[,]\s*-?\d{16,}\s*(?=[,\]}])/.test(parsed.text)) ctx.warn({ type: 'large-number', node: '(workflow)', message: 'The JSON has a number with 16 or more digits. Numbers that long can lose their last digits when re-written; n8n usually stores such ids as text.' });

    list.forEach(function (wf) { processWorkflow(ctx, wf); });
    sweep(ctx, data);
    worthALook(ctx, data);

    var byRule = {}, total = 0;
    ctx.findings.forEach(function (f) { byRule[f.rule] = (byRule[f.rule] || 0) + f.count; total += f.count; });
    return { ok: true, output: JSON.stringify(data, null, opts.indent), data: data, findings: ctx.findings, warnings: ctx.warnings, summary: { total: total, byRule: byRule }, options: opts };
  }

  return { redact: redact, RULES: RULES, VERSION: VERSION, HIDDEN: HIDDEN };
});
