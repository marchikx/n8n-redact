# n8n-redact

Paste an n8n workflow JSON, get back a copy without keys, emails, webhook paths, credential names, your instance ID and pinned data. Free, no sign-up, one HTML file that runs in your browser tab. Made for the moment before you post a workflow in a forum question.

Page: https://marchikx.github.io/n8n-redact/

It is a convenience, not a guarantee. It looks in the places where n8n and the usual APIs keep secrets and personal data, and it misses odd ones (see [What it misses](#what-it-misses)). Read the copy before you post it.

## What you get

- The same workflow, with every replaced value turned into a readable placeholder (`YOUR_API_KEY_1`, `YOUR_EMAIL_1@example.com`, `YOUR_WEBHOOK_PATH_1`, `[redacted]`), so the person helping you can still follow it. The same value always gets the same placeholder.
- A list of what was replaced: node, field and rule, never the original value.
- A list of long random-looking strings that no rule recognised. They are left as they are; check them by hand.
- A switch for each of the 13 rules, and a choice for pinned data: hide the values and keep the structure (default), remove it, or keep it.

Node names are never changed, because the `connections` block points at them. A customer name inside a node title is only warned about.

## The 13 rules

| Rule | Replaces |
|---|---|
| `named-secrets` | Values under secret-looking names: headers, query parameters, body fields and Set fields called Authorization, api_key, token, password, secret and similar. |
| `bearer-basic` | The value after "Bearer" or "Basic" in any text. |
| `token-formats` | Known key formats: Stripe, OpenAI, Slack, GitHub, AWS, Google, Telegram, JWT, SendGrid, private key blocks and a few more. |
| `url-secrets` | `user:password@host`, `?api_key=...` in URLs, Slack, Discord, Zapier, Make, Teams and Telegram bot URLs. |
| `text-assignments` | Keys written inside text or code: `"client_secret": "..."`, `const apiKey = "..."`, `DB_PASSWORD=...` in JSON bodies, Code nodes and sticky notes. |
| `credentials` | The id and name of each credential (n8n exports these, never the secret itself). |
| `webhook-paths` | The path of a Webhook node, `webhookId`, and the part after `/webhook/` in a URL. |
| `instance-url` | `*.n8n.cloud` and any host that serves `/webhook/` URLs, including a public IP address. `localhost` and private or documentation addresses stay. |
| `instance-ids` | `meta.instanceId`, the workflow id, the error workflow and Execute Workflow targets. |
| `resource-ids` | Resource locators such as a Google Sheets document id, its cached name and URL. AI model names stay. |
| `emails` | Email addresses, everywhere, including notes and credential names. `example.com` addresses stay. |
| `phones` | International (`+34 612 345 678`) and US (`415-555-0132`) formats, and fields called phone or mobile. |
| `pin-data` | Pinned test data saved inside the workflow: the values are hidden and the structure stays. |

Sticky-note text and the workflow name are treated like any other text.

## What it misses

A tester who had not seen the code wrote 20 small workflows with 25 invented secrets hidden in unusual places (`research/redteam-run.mjs`; counts in `research/results/redteam_19.12.json`). Version 0.1 removed **2 of the 25**: a Postgres connection string in a Set field and a `Bearer%20…` token inside a Cookie header. 23 stayed in. By the tester's own labelling, 10 of the 20 places were ones the rules above claim to cover in an awkward form, and 10 were outside the rules; some of those labels are generous. Twenty fragments are a small sample, and they were written to be hard.

Places where a value survives today:

| Place | Why it slips through |
|---|---|
| A key inside a JSON string that is itself inside a JSON string (escaped twice) | the text rules expect one level of quoting |
| A password in percent-encoded form in a URL (`user%3Apass@host`) | only `user:pass@host` is recognised |
| A `.env` block in a Code node with names that do not look secret (`COOKIE_SIGNER`, `LICENSE_SEAT`) | the name decides, not the value |
| A command line such as `aws configure set aws_secret_access_key …` or `curl -u user:pass …` | only `name=value` and `name: value` shapes are recognised |
| A form-encoded body with URL-encoded bracketed names (`LoginForm%5Bpwd%5D=…`) | the name is not reduced to `pwd` |
| An email written `name%40host.tld` or "name at host dot tld" | only `name@host.tld` |
| A phone written `00 44 (0)7700 900481` | only the formats listed above |
| A Twilio SID and auth token written as plain words in a node's notes | no rule for that format, not written as `name=value` |
| A customer's name, a street address, an IBAN, private IP addresses, internal host names | not secrets by pattern; the tool does not try |
| A hard-coded comparison value in an If node, a value in `staticData`, Airtable and Notion ids in URLs | no name or format to recognise them by |

Found a place that is not on this list? Open an issue with an invented example, not your real data.

## Check it yourself

1. Save the page (Ctrl+S), turn your internet off, open the saved file. It works the same.
2. Open the browser developer tools, Network tab, paste a workflow, press Redact. The list stays empty.
3. `docs/index.html` is one file with its own Content Security Policy at the top (`default-src 'none'`, no form posts, no base URL, only this one script and this one style, by hash). Its SHA-256 is in `docs/index.html.sha256`. The code that does the work is `src/redact.js`, and the page contains it as it is. A test fails if the page contains an outside address, an inline style or handler, or the words "safe", "clean", "secure" or "guarantee".

A policy that the page sets for itself is something you check, not something you take on trust: that is why steps 1 and 2 are there.

## How it was tested

- `npm test`: tests for each rule on workflows shaped like the JSON n8n puts on the clipboard, hostile input (HTML in names, `__proto__`-style keys, 5 MB in under 6 s), and the built page. Fake keys in the tests are put together from parts when the tests run, so no file here contains a string that looks like a live key.
- `npm run mutate`: switches each rule off in a copy of the code; the tests must turn red for every one of the 13 (and for a stub that does nothing). `npm run mutate:page` breaks a copy of the built page 16 ways; `test/build.test.js` must catch each.
- `node scripts/n8n-import-check.mjs` (needs the n8n CLI): each redacted fixture goes through `n8n import:workflow` and `n8n export:workflow` in a throw-away folder, and nodes, connections and parameters come back the same (n8n 2.34.4). CLI import is not the same as pasting into the editor canvas.
- Real posts: `research/corpus-run.mjs` ran the engine over every workflow JSON in the 8,000 public forum posts described below. It kept only counters (`research/results/corpus_run_19.12.json`). Result in short: 172 of 174 JSON blocks (166 of the 168 posts) were valid JSON to start with, the other two are cut off in the post itself; all 172 came out as valid JSON with the same nodes and the same connections, running the engine on its own output replaced nothing more, and the patterns the forum scan uses found no instance ID, email, webhook UUID path, n8n.cloud address or key-shaped value left. That shows that the known forms are gone from this sample, not that nothing is left: people had already cleaned most of these posts by hand, which is why the red-team numbers above matter more.

## What the forum looks like

`research/forum_scan.mjs` read 8,000 consecutive posts from the public n8n community forum, 16 October to 18 December 2026. 168 of them contain a workflow JSON. In those 168 posts (counters only, no values or names stored): 17 have an `instanceId`, 13 contain an email address somewhere in the post, 12 have a literal under a name like `authorization` or `api_key` (none of them looks like a real key; people already put stand-ins there) and 2 have pinned data.

This is one forum over nine weeks, not a measure of how often anyone leaks anything. It says what is left in a pasted workflow after people have done their own cleaning: mostly identity and test data, rarely keys.

## Use the engine in code

```js
const { redact } = require('./src/redact.js');
const r = redact(jsonText, { rules: { phones: false }, pinData: 'values' });
// r.ok, r.output (string), r.findings (node, path, rule, placeholders), r.warnings, r.summary
```

No dependencies, no network. `npm run build` writes `docs/index.html`; `npm run check` builds, tests and mutates.

## Licence

MIT. Made by Andrii (Marchik on the n8n community forum).
