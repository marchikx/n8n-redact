/* Page logic. No network, no storage: the text you paste lives in this tab only. */
(function () {
  'use strict';
  var R = window.N8nRedact, S = window.N8nSample;
  var $ = function (id) { return document.getElementById(id); };
  var input = $('input'), output = $('output'), shadow = $('shadow'), pin = $('pin'), rulesBox = $('rules');
  var lastText = '';
  // The "script did not start" notice is only ever shown (by CSS, after 1.5 s) when this script never ran.
  if ($('boot')) $('boot').remove();
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  var GROUPS = [
    ['secrets', 'Secrets'], ['identity', 'Who and where you are'], ['people', 'People'], ['data', 'Test data'],
  ];

  // ----- options: one checkbox per rule, built from the engine's own list -----
  GROUPS.forEach(function (g) {
    var rules = R.RULES.filter(function (r) { return r.group === g[0] && r.id !== 'pin-data'; });
    if (!rules.length) return;
    var fs = document.createElement('fieldset');
    var lg = document.createElement('legend'); lg.textContent = g[1]; fs.appendChild(lg);
    rules.forEach(function (r) {
      var row = document.createElement('label'); row.className = 'check';
      var cb = document.createElement('input'); cb.type = 'checkbox'; cb.checked = true; cb.value = r.id; cb.addEventListener('change', rerun);
      var txt = document.createElement('span');
      var t = document.createElement('span'); t.className = 't'; t.textContent = r.label;
      var h = document.createElement('span'); h.className = 'h'; h.textContent = r.hint;
      txt.appendChild(t); txt.appendChild(h); row.appendChild(cb); row.appendChild(txt); fs.appendChild(row);
    });
    rulesBox.appendChild(fs);
  });
  pin.addEventListener('change', rerun);

  function options() {
    var rules = {};
    Array.prototype.forEach.call(rulesBox.querySelectorAll('input[type=checkbox]'), function (cb) { rules[cb.value] = cb.checked; });
    return { rules: rules, pinData: pin.value };
  }

  // ----- run -----
  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many); }

  function run(fromButton, isRerun) {
    var text = input.value;
    if (!text.trim()) { showError('Paste a workflow first. In n8n: select all nodes, press Ctrl+C, then paste here.'); return; }
    var res = R.redact(text, options());
    if (!res.ok) { showError(res.error.message); return; }
    lastText = res.output;
    show(res, fromButton, isRerun);
  }
  function rerun() { if (input.value.trim() && lastText) run(false, true); }

  function showError(msg) {
    $('result').hidden = true; $('report').hidden = true; $('empty').classList.remove('hide');
    var box = $('messages');
    $('result').hidden = false; $('result-title').textContent = 'Nothing to show yet';
    $('counts').textContent = ''; output.textContent = ''; $('copy').disabled = true; $('download').disabled = true;
    box.textContent = '';
    var d = document.createElement('p'); d.className = 'notice err'; d.setAttribute('role', 'alert'); d.textContent = msg; box.appendChild(d);
    $('empty').classList.add('hide');
  }

  var RX_CHIP = /(YOUR_[A-Z0-9_]+_\d+(?:@example\.com)?|\[redacted\])/g;
  function renderOutput(text) {
    output.textContent = '';
    if (text.length > 400000) { output.textContent = text.slice(0, 100000) + '\n… (' + (text.length - 100000) + ' more characters. The copy button copies all of it.)'; return; }
    var parts = text.split(RX_CHIP), i = 0;
    var frag = document.createDocumentFragment();
    parts.forEach(function (p, k) {
      if (k % 2 === 1) { var s = document.createElement('span'); s.className = 'chip'; s.textContent = p; s.style.setProperty('--i', String(Math.min(i, 14))); i += 1; frag.appendChild(s); }
      else if (p) frag.appendChild(document.createTextNode(p));
    });
    output.appendChild(frag);
  }

  function show(res, fromButton, isRerun) {
    $('empty').classList.add('hide');
    var box0 = $('result'), wasHidden = box0.hidden;
    box0.hidden = false;
    if (wasHidden) { box0.classList.remove('enter'); void box0.offsetWidth; box0.classList.add('enter'); }
    output.classList.toggle('fresh', !isRerun);
    $('copy').disabled = false; $('download').disabled = false;
    $('copy-status').textContent = ''; $('copy-status').className = 'copy-status';
    var total = res.summary.total;
    var nodeSet = {};
    res.findings.forEach(function (f) { nodeSet[f.node] = 1; });
    var nodesHit = Object.keys(nodeSet).length;
    var title = total ? 'Replaced ' + plural(total, 'thing', 'things') + ' in ' + plural(nodesHit, 'place', 'places') : 'Nothing to replace was found';
    $('result-title').textContent = title;
    $('status').textContent = title + '.';

    var by = {};
    GROUPS.forEach(function (g) { by[g[0]] = 0; });
    R.RULES.forEach(function (r) { by[r.group] += res.summary.byRule[r.id] || 0; });
    var bits = GROUPS.filter(function (g) { return by[g[0]]; }).map(function (g) { return g[1] + ': ' + by[g[0]]; });
    $('counts').textContent = bits.length ? bits.join('. ') + '.' : 'The usual places had nothing in them. Read the copy anyway.';

    var box = $('messages'); box.textContent = '';
    res.warnings.filter(function (w) { return w.type === 'not-workflow' || w.type === 'large-number'; }).forEach(function (w) {
      var d = document.createElement('p'); d.className = 'notice warn'; d.textContent = w.message; box.appendChild(d);
    });

    renderOutput(res.output);
    shadow.value = res.output;
    report(res);
    if (fromButton) {
      $('result-title').focus({ preventScroll: true });
      $('result').scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
    } else if (!isRerun && $('result').getBoundingClientRect().top > window.innerHeight - 120) {
      // Pasted on a narrow screen: the copy appeared below the fold, so bring it into view (focus stays in the box).
      $('result').scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
    }
  }

  function report(res) {
    var body = $('report-body'); body.textContent = '';
    var order = [], groups = {};
    res.findings.forEach(function (f) { if (!groups[f.node]) { groups[f.node] = []; order.push(f.node); } groups[f.node].push(f); });
    order.forEach(function (name) {
      var blk = document.createElement('div'); blk.className = 'node-block';
      var h = document.createElement('h3'); h.textContent = name; blk.appendChild(h);
      var ul = document.createElement('ul');
      groups[name].forEach(function (f) {
        var li = document.createElement('li');
        var p = document.createElement('span'); p.className = 'path'; p.textContent = f.path + (f.count > 1 ? ' (' + f.count + ')' : '');
        var w = document.createElement('span'); w.className = 'what'; w.textContent = f.label;
        var ph = document.createElement('span'); ph.className = 'ph';
        f.placeholders.slice(0, 3).forEach(function (x) { var c = document.createElement('span'); c.className = 'chip'; c.textContent = x; ph.appendChild(c); });
        if (f.placeholders.length > 3) { var m = document.createElement('small'); m.textContent = '+' + (f.placeholders.length - 3) + ' more'; ph.appendChild(m); }
        li.appendChild(p); li.appendChild(w); li.appendChild(ph); ul.appendChild(li);
      });
      blk.appendChild(ul); body.appendChild(blk);
    });
    $('report').hidden = !order.length && !res.warnings.length;
    if (!order.length) { var p0 = document.createElement('p'); p0.textContent = 'Nothing matched the rules.'; body.appendChild(p0); }

    var looks = res.warnings.filter(function (w) { return w.type !== 'not-workflow' && w.type !== 'large-number'; });
    var list = $('look-list'); list.textContent = '';
    looks.forEach(function (w) {
      var li = document.createElement('li');
      li.textContent = (w.node ? w.node + (w.path ? ', ' + w.path : '') + ': ' : '') + w.message;
      list.appendChild(li);
    });
    $('look').hidden = !looks.length;
  }

  // ----- copy and download -----
  function setStatus(msg, fail) { var s = $('copy-status'); s.textContent = msg; s.className = 'copy-status' + (fail ? ' fail' : ''); }
  function legacyCopy() {
    try {
      shadow.classList.remove('sr-only'); shadow.removeAttribute('aria-hidden');
      shadow.focus(); shadow.select(); shadow.setSelectionRange(0, shadow.value.length);
      var ok = document.execCommand && document.execCommand('copy');
      shadow.classList.add('sr-only'); shadow.setAttribute('aria-hidden', 'true');
      return !!ok;
    } catch (e) { return false; }
  }
  function selectOutput() {
    var r = document.createRange(); r.selectNodeContents(output);
    var sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(r);
  }
  $('copy').addEventListener('click', function () {
    if (!lastText) return;
    var done = function () { setStatus('Copied. Read it once before you post it.'); };
    var fallback = function () {
      if (legacyCopy()) { done(); $('copy').focus(); return; }
      output.focus(); selectOutput(); setStatus('Your browser blocked copying. The text is selected: press Ctrl+C.', true);
    };
    if (navigator.clipboard && navigator.clipboard.writeText && window.isSecureContext) navigator.clipboard.writeText(lastText).then(done, fallback);
    else fallback();
  });
  $('download').addEventListener('click', function () {
    if (!lastText) return;
    var url = URL.createObjectURL(new Blob([lastText], { type: 'application/json' }));
    var a = document.createElement('a'); a.href = url; a.download = 'workflow.redacted.json';
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
    setStatus('Downloaded workflow.redacted.json.');
  });

  // ----- input: button, paste, file, drop, sample -----
  $('go').addEventListener('click', function () { run(true); });
  input.addEventListener('paste', function () { setTimeout(function () { run(false); }, 0); });
  input.addEventListener('keydown', function (e) { if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); run(true); } });
  $('sample').addEventListener('click', function () { input.value = S.build(); run(true); });

  function readFile(f) {
    if (!f) return;
    if (f.size > 30 * 1024 * 1024) { showError('That file is over 30 MB. An n8n workflow is normally well under 1 MB.'); return; }
    var fr = new FileReader();
    fr.onload = function () { input.value = String(fr.result); run(true); };
    fr.onerror = function () { showError('The file could not be read.'); };
    fr.readAsText(f);
  }
  $('file').addEventListener('change', function (e) { readFile(e.target.files && e.target.files[0]); e.target.value = ''; });
  ['dragenter', 'dragover'].forEach(function (ev) { input.addEventListener(ev, function (e) { e.preventDefault(); input.classList.add('dragging'); }); });
  ['dragleave', 'drop'].forEach(function (ev) { input.addEventListener(ev, function () { input.classList.remove('dragging'); }); });
  input.addEventListener('drop', function (e) {
    var f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (f) { e.preventDefault(); readFile(f); }
  });
})();
