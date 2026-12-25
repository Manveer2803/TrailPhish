# TrailPhish v2

Independent email investigation and threat intelligence workbench by Manveer Kaur Grewal.

## Deployment on existing GitHub / Vercel project
1. Extract the v2 ZIP. Upload its CONTENTS (including public, api and lib directories, and the files package.json, vercel.json, README.md and test.cjs) into the root of the existing TrailPhish repository.
2. Commit changes. Overwrite existing vercel.json, README.md and test.cjs. Old v1 root HTML, JavaScript and CSS may remain in GitHub temporarily, but only the public directory is served. They can be removed later.
3. If Vercel has a customized output-directory override, select public. The vercel.json specifies this output directory explicitly. Application preset: Other. Root directory: ./. No build command.
4. Wait for deployment. Open the live website, test the fictional email example and look up example.com in Domain Intelligence.

## Optional VirusTotal reputation
The DNS and local email investigation do not require credentials. For authorized personal, noncommercial testing, enable reputation lookups by creating the following Vercel project environment variables, selecting Production (and Preview if needed), and redeploying:
- VIRUSTOTAL_API_KEY: your personal VirusTotal API key.
- TRAILPHISH_ANALYST_TOKEN: a unique, strong secret at least 24 characters long (preferably a 32-byte random value from a password manager). Enter this token only in your own deployed site's Reputation lookup screen.

Never place either secret in GitHub, screenshots, frontend code, or public documentation. Your VirusTotal API key is server-side; the analyst token is sent only to your own deployment's reputation endpoint. Neither is stored by the browser application. The endpoint is disabled unless both environment variables exist. This simple token gate is a portfolio prototype, not full multiuser authentication or enterprise-grade abuse prevention. Leave the integration disabled for a public demo if you do not need it. Respect the VirusTotal API terms and quotas. The public API is for permitted noncommercial use only; do not use a free key for MSP business workflows. Indicators queried through VirusTotal may be added to its shared dataset. Do not share sensitive, confidential or personal indicators.
Reference: https://docs.virustotal.com/reference/public-vs-premium-api and https://docs.virustotal.com/reference/ip-info

## Architecture
- public/: standalone browser-local email parser, analysis dashboard, theme control, and intelligence panels
- api/dns.js: fixed Google DNS-over-HTTPS endpoint; looks up SPF, DMARC, MX, A, AAAA and optional DKIM selector
- api/reputation.js: optional gated VirusTotal report retrieval; fixed provider endpoint; domain/IP/SHA-256 only
- lib/validate.cjs: input validation
- test.cjs: local parser and mocked API tests, run node test.cjs

Only manually entered domain/selector or explicitly authorized reputation indicator is sent to an external lookup provider. Raw emails or attachment contents are not uploaded by the application. The email analysis engine never follows links or executes attachments. Dashboard counters are session-only.

## Interpretation and limitations
The email analysis is heuristic triage. Reported SPF, DKIM and DMARC results are unverified. DNS checks published records for exact names; they do not authenticate particular messages or implement organizational-domain DMARC fallback. VirusTotal results are external observations, not a malware verdict. SHA-256 is available for successfully decoded MIME attachments supported by the parser, not every file format. Reputation lookup requires internet connectivity, private credentials and provider permissions. The API handlers were tested with mocked provider responses; deployment and live services must be verified after import.

## Test
Run node test.cjs with Node.js 22 or compatible recent Node.js.
