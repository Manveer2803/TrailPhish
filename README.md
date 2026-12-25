# TrailPhish

Independent email security analysis workbench by Manveer Kaur Grewal.

TrailPhish is a static web application. It uses plain HTML, CSS and JavaScript. It does not require ChatGPT, OpenAI, a paid API, Supabase, a database, or a backend. Emails are parsed locally in the browser and are not uploaded by the application.

## Test locally

Extract the ZIP file. Open index.html in a browser. For a local web server with browser cryptographic support, run:

    python -m http.server 8080

Then open http://localhost:8080 and select Load example -> Analyze email. The example uses fictional addresses and inert attachment bytes.

## Publish with GitHub and Vercel

1. Create a new GitHub repository named TrailPhish.
2. Upload the contents of this directory (not this folder or the ZIP itself) to the repository root. The root must contain index.html, app.js, analyzer.js, style.css and vercel.json.
3. In Vercel, import that repository as a new project. Choose Other if asked for a framework. No build step or environment variables are required.
4. Deploy and open the deployment URL. Test with the fictional example.

You may also host the static files on another web server. For all deployments, use HTTPS.

## How it works

- Parses RFC-style email headers, unfolded header lines and selected MIME parts.
- Reads message-reported SPF, DKIM and DMARC results and identifies conflicts. Does not independently authenticate messages.
- Extracts HTTP(S) URLs and renders defanged, non-clickable strings without visiting destinations.
- Identifies selected filename, extension, archive and Windows executable signature indicators. SHA-256 is available for successfully decoded base64 or quoted-printable attachment bytes when browser Web Crypto is available.
- Assigns a transparent heuristic risk score and lists supporting findings. The score is not a probability of maliciousness.
- Exports a JSON investigation report excluding the raw message body. Reports may still contain confidential information in the headers or extracted indicators.
- Limits input size to 12 MB and bounds multipart recursion and part counts.

## Limitations

TrailPhish is a prototype for triage and educational use. Header data may have been forged. It does not perform live DNS/reputation lookups, cryptographic verification of DKIM, full malware scanning, archive extraction, or attachment execution. MIME parsing is intentionally limited and not production-forensics-grade. Verify findings with your trusted email gateway or approved security tooling. Only use authorized data and share reports carefully.

## Planned enhancements

Live DNS and reputation enrichment via a dedicated backend with consent and privacy controls; standards-compliant MIME/authentication validation; optional case history and investigation reporting.
