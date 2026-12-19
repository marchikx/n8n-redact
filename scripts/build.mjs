// Builds docs/index.html: one file with the CSS and JS inlined and a Content-Security-Policy that only allows exactly that CSS and JS.
// Also writes docs/index.html.sha256 and a small docs/404.html. Usage: node scripts/build.mjs
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (f) => readFileSync(join(ROOT, f), 'utf8').replace(/\r\n/g, '\n');
const sha256b64 = (s) => createHash('sha256').update(s, 'utf8').digest('base64');

const css = read('src/style.css').trim();
const js = [read('src/redact.js'), read('src/sample.js'), read('src/app.js')].map((x) => x.trim()).join('\n\n');
let html = read('src/index.template.html');

// The hash covers the exact text between the tags, newlines included.
const styleText = `\n${css}\n`, scriptText = `\n${js}\n`;
const csp = [
  "default-src 'none'",
  `script-src 'sha256-${sha256b64(scriptText)}'`,
  `style-src 'sha256-${sha256b64(styleText)}'`,
  'img-src data:',
  "form-action 'none'",
  "base-uri 'none'",
].join('; ');

html = html.replace('<!--CSP-->', `<meta http-equiv="Content-Security-Policy" content="${csp}">`);
html = html.replace('<style>\n/*CSS*/\n</style>', () => `<style>${styleText}</style>`);
html = html.replace('<script>\n/*JS*/\n</script>', () => `<script>${scriptText}</script>`);
const lines = html.split('\n').length;
html = html.replace('{{LINES}}', String(Math.round(lines / 50) * 50));

if (/\/\*(CSS|JS)\*\/|<!--CSP-->|\{\{/.test(html.replace(js, '').replace(css, ''))) throw new Error('a placeholder was left in the page');
mkdirSync(join(ROOT, 'docs'), { recursive: true });
writeFileSync(join(ROOT, 'docs', 'index.html'), html);
writeFileSync(join(ROOT, 'docs', 'index.html.sha256'), `${createHash('sha256').update(html, 'utf8').digest('hex')}  index.html\n`);
writeFileSync(join(ROOT, 'docs', '404.html'), `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; form-action 'none'; base-uri 'none'"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Page not found</title></head>
<body><main><h1>Page not found</h1><p><a href="./">Go to the redaction page</a></p></main></body></html>
`);
console.log(`docs/index.html: ${html.length} bytes, ${lines} lines; CSP: ${csp}`);
