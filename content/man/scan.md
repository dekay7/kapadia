---
title: Security scan
desc: grade a domain or ip's security setup
order: 8
---
Grades how well a domain or IP address is secured. A low grade means missing protections, not that a site is dangerous to visit. For that, use [link](/link/).

Runs a complete passive security and intelligence scan for a public domain name or IP address. No port scanning or intrusive probing is performed. 5 scans per minute.

A check that fails or times out is reported as such and is never shown as a pass. A domain that does not exist gets an error, not a grade.

## What is checked

### Network and location (IP addresses)

Location estimate, ASN, organisation, IP classification, and reverse DNS (`PTR`). Uses `ipwho.is`, falling back to `ipapi.co` and `get.geojs.io`. **scan my ip** uses Cloudflare's own edge metadata for your connection without asking third-party geolocation services.

### IP exposure (Shodan InternetDB)

For a public IPv4 address, or up to 3 resolved IPv4 addresses of a domain, queries `internetdb.shodan.io` for passively observed open ports, detected software (CPEs), known CVEs, hostnames, and risk tags. Shodan InternetDB covers IPv4 only.

### Threat intelligence (optional enrichment)

When configured with free-tier API keys on the server, the scanner also checks:

- **VirusTotal** (`VT_API_KEY`): multi-engine reputation across security vendors for domains and IPs
- **AbuseIPDB** (`ABUSEIPDB_API_KEY`): 90-day IP abuse confidence score, report count, and Tor exit flag
- **GreyNoise** (`GREYNOISE_API_KEY`): whether an IPv4 is an active internet scanner or a known benign service (RIOT)
- **urlscan.io** (`URLSCAN_API_KEY`): recent public headless-browser scan verdicts for domains

Threat-intelligence results for non-self scans are cached in Cloudflare KV for 6 hours (keyed by a SHA-256 hash of the target) and subject to daily per-provider caps to stay within free-tier quotas.

### Web and headers (domains)

- Whether `http://` redirects to `https://`
- Security headers on the final HTTPS response: HSTS (and `max-age`), Content-Security-Policy (flagging policies that do not limit scripts, and scripts allowed by `unsafe-inline` or `unsafe-eval`), clickjacking protection (`X-Frame-Options` or CSP `frame-ancestors`), `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, and version leakage in `Server`, `X-Powered-By`, or `X-AspNet-Version`
- `/.well-known/security.txt` (RFC 9116), including contact and expiry

Private, reserved, and internal addresses are blocked before any request is sent, including after DNS resolution and on every redirect hop.

### DNS and email security (domains)

Queried through Cloudflare DNS over HTTPS:

- DNSSEC validation (`AD` flag) and CAA records
- SPF policy, following `redirect=`, and DNS lookup count against the RFC 7208 limit of 10, without following included records
- DMARC policy (`none`, `quarantine`, or `reject`), taken from the parent domain when a subdomain has none, and email spoofing verdict
- More than one SPF or DMARC record, which makes mail servers ignore them
- MX mail servers
- DKIM keys under 12 common selector names: `default`, `google`, `k1`, `selector1`, `selector2`, `mail`, `dkim`, `mandrill`, `mailjet`, `pm`, `sendgrid`, `sparkpost`. Other names may exist, so finding none is not scored. RSA keys under 2048 bits are marked weak, and revoked keys are not counted as working
- MTA-STS, TLS-RPT, and BIMI presence. Policy files are not fetched

### Registration and certificates (domains)

- RDAP registration details of the registered domain (registrar, registration/expiry dates, status, name servers)
- Subdomains seen in certificate transparency logs via `crt.sh` (first 40)

## Scoring

Scans start at 100 and deduct points for confirmed exposures and missing controls, producing a letter grade from `A` (90-100) to `F` (under 50). If none of the security checks succeed, no score is shown.

## Privacy

All lookups run from Cloudflare's edge. Outside services see the domain or IP you scan, not your own IP address (unless you scan your own IP). Nothing is logged by this site.
