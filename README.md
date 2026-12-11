# MailScope

**Client-side email header analysis for phishing triage.** Paste a raw header, get the authentication verdicts, the real routing path and a defanged, ticket-ready report — without the message ever leaving your browser.

Live: **https://mailscope.org**

![MailScope analyzing a sample header](docs/screenshot.png)

---

## Why this exists

Most header analysers are SaaS: you paste the raw email into someone else's server. If you work in an MSSP, a bank, a hospital or anywhere with client data, that is a data-processing problem — an undocumented processor receiving message content and PII, with no DPA to point at when someone asks.

MailScope does the parsing locally. There is no backend, no account, no telemetry, and no request that carries your message anywhere. You can verify that in ten seconds: open devtools → Network, paste a header, and watch that nothing is posted.

The CSP the site ships with is deliberately hostile to itself:

```
default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'unsafe-inline';
img-src 'self' data:; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none';
```

No external scripts, no fonts, no analytics, no images from third parties. If someone ever adds a tracker, this breaks loudly instead of silently leaking.

## What it extracts

**Triage output (what the queue actually needs)**

| Output | Detail |
|---|---|
| **Authentication** | SPF / DKIM / DMARC exactly as the receiving MTA reported them, plus alignment — no interpretation |
| **Signals to review** | A neutral checklist of divergences (alignment failures, lookalike Reply-To or link hosts, double extensions, first-hop IP, Message-ID domain) — facts, never a verdict |
| **Next checks** | Suggested actions (out-of-band verification, domain age, sandbox the hash, consider a compromised account) |
| **Links** | Every URL in the body, entity-decoded, deduped, **defanged**, flagged when the host is a lookalike of the From domain |
| **Attachments** | Filename, declared type, decoded size, **SHA-256** of the bytes, double-extension flag — decoded in-memory, never rendered |
| **Received chain** | Hop table (bottom-up) with HELO, IP, protocol and time deltas between hops |
| **Identity** | From vs Return-Path vs Reply-To vs link hosts, with lookalike detection |
| **Export** | Copy IOCs as CSV, STIX-lite, or a **shareable report link** that carries the header in the URL fragment — no server involved |

**Raw fields**

| Area | What you get |
|---|---|
| Routing | `Received` chain walked bottom-up, ingress IP, HELO/PTR names, hop timestamps |
| Authentication | SPF / DKIM / DMARC verdicts exactly as the receiving MTA reported them, plus policy (`p=`, `sp=`) |
| Identity | `From` vs `Return-Path` vs `Reply-To` divergence, Message-ID structure |
| Content | RFC 2047 subject decoding (`=?UTF-8?B?…?=`), MIME structure, base64 parts |
| Indicators | URLs and IPs extracted and **defanged** (`hxxps://`, `[.]`, `[@]`) before they reach the clipboard |
| Output | Copy-ready SOC report block formatted for ServiceNow / Jira tickets |

## Use it

Nothing to install — open **https://mailscope.org** and paste a raw header.

Getting the raw header:

| Client | Where |
|---|---|
| Gmail (web) | ⋮ next to Reply → **Show original** → **Copy to clipboard** |
| Outlook (web) | **⋯** → **View** → **View message source** |
| Outlook (desktop) | **File** → **Properties** → *Internet headers* |
| Apple Mail | **View** → **Message** → **All Headers** (or Raw Source) |
| Thunderbird | **View** → **Headers** → **All** (Ctrl+U for source) |
| `.eml` file | open in any text editor — headers sit above the first blank line |

Don't forward the message first: forwarding prepends your own mail server's hops and buries the original chain.

## Guides

The tool is the shortcut; the reference material is how you get good at the call:

- [Phishing email header analysis — the five fields that decide the verdict](https://mailscope.org/phishing-email-header-analyzer/)
- [How to read email headers, client by client](https://mailscope.org/how-to-read-email-headers/)
- [Email header fields explained (reference)](https://mailscope.org/email-header-fields-explained/)
- [SPF, DKIM and DMARC — what a pass or fail actually proves](https://mailscope.org/spf-dkim-dmarc-check/)
- [Analysing a .eml without uploading it](https://mailscope.org/analyze-eml-without-uploading/)
- [Phishing triage template — the fields a ticket needs](https://mailscope.org/phishing-triage-template/)
- [Printable one-page cheat sheet (PDF)](https://mailscope.org/email-header-cheatsheet/)

## Self-host

Static HTML, vanilla JS, no build step. `wrangler.jsonc` deploys it as a Cloudflare Worker with static assets:

```bash
git clone https://github.com/gs8822156/mailscope
cd mailscope
npx wrangler deploy            # Cloudflare Worker + static assets
```

Any static host works too (S3, nginx, GitHub Pages) — copy the files; `_headers` only applies on Cloudflare, so re-add the CSP there if you move it.

## Security notes

- Parsing runs in the browser; the only network requests the app makes are for its own CSS/PNG assets.
- Reports are generated in memory; nothing is persisted between sessions.
- Defanging happens at render time, so the copy button never emits a live URL.
- If you find a parsing bug that could be abused (for example a regex that hangs on a hostile header), open an issue — that class of bug is in scope.

## Roadmap

- Bulk `.eml` triage (multiple samples → one campaign view)
- IOC enrichment via user-supplied API keys (VirusTotal / AbuseIPDB), called from the browser, never proxied
- Browser extension / right-click action on `.eml` files
- Optional ARC chain display for forwarded messages

## Contributing

Issues and PRs welcome — especially real-world header shapes that break the parser (malformed `Received` chains, exotic encodings, non-ASCII display names). Redact the content; the header structure is what matters.

## License

Not declared yet — check with the maintainer before redistributing.
