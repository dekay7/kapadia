---
title: JSON API
desc: the endpoints behind the tools
order: 21
was: api-reference
---
All endpoints are `GET` under `https://kapadia.org` and return JSON. Errors are a non-2xx status with `{"error": "..."}`. Responses are not cached. Other web pages cannot read them: CORS allows only `https://kapadia.org`.

```bash
curl "https://kapadia.org/api/dns?domain=example.com"
```

Limits are per IPv4 address (or IPv6 /64 prefix) per minute. Over the limit returns 429.

## /api/info

Your connection as Cloudflare sees it. No parameters. 60 per minute. Unknown values are `null`.

`ipv4`, `ipv6`, `country`, `countryName`, `city`, `region`, `regionCode`, `postalCode`, `timezone`, `latitude`, `longitude`, `asn`, `asOrganization`, `colo`

## /api/dns

`domain` (required). 20 per minute.

```json
{ "A": [{ "name": "example.com", "ttl": 300, "data": "192.0.2.1" }], "AAAA": [] }
```

Keys are `A`, `AAAA`, `CNAME`, `MX`, `NS`, `TXT`, and `SOA`, each holding only records of that type. `failed` lists the types whose lookup failed, and is left out when none did. 400 for a missing or bad domain, 404 if it does not exist, 502 if the lookup failed.

## /api/link

`url` (required, URL-encoded). 10 per minute.

- `hops`: each request, with `url`, `status`, and where they apply `location`, `metaRefresh`, `domainChanged`, `downgrade`, `unreachable`, and `error`
- `input`, `inputScheme`, `inputIsIP`, `hasPunycode`, `isShortener`
- `finalUrl`, `finalHostname`, `finalBaseDomain`, `finalTld`, `suspiciousTld`
- `hasDowngrade`, `domainChanges`, `hasMetaRefresh` (also a `Refresh` header), `hasJsRedirect`
- `domain` (registrar, dates, status, name servers, `agedays`, `expiryDays`), `rdapError`, `dns` (`a`, `aaaa`)
- `intel.virustotal` (`ok`, `found`, `malicious`, `suspicious`, `harmless`, `undetected`, `total`, `link`), missing when it was not asked
- `signals`: `level`, `reason`, `deduction`
- `verified`, `score`, `grade`, `verdict`

When `verified` is false the destination could not be inspected: `score` and `grade` are `null` and `verdict` says why. 400 for a URL that is invalid or not allowed.

## /api/chain

`url` (required, URL-encoded). 5 per minute.

- `url`, `fetched_url`, `truncated` (the page was cut at 128 KB), `timestamp`
- `resource_count`, `skipped_count` (over the limit of 20, or 4 per origin), `unprotected_count`, `unverified_count` (failed or too big, not counted as protected)
- `has_auth_form`, `has_payment_form`
- `overall_score`, `overall_risk`: `low`, `medium`, `high`, `critical`, or `unknown`
- `resources`, see below

Each resource has `src`, `sha256`, `sha256b64`, `sha512`, `sha512b64`, `sri_expected`, `sri_present`, `sri_match`, `consensus_match`, `npm`, `npm_match`, `truncated`, `risk`, `risk_score`, and `error`. The match fields are `true`, `false`, or `null` when nothing could be compared. `truncated` means over 256 KB and not hashed. A resource that could not be fetched has `error` set and risk `unknown`.

400 for a URL that is invalid or not allowed, 502 if the page could not be fetched.

## /api/osint

`mode` (`username` or `email`) and `target`, both required. 5 per minute.

```json
{ "mode": "username", "target": "octocat", "timestamp": "...", "data": {} }
```

| Mode | Fields in `data` |
|---|---|
| username | `username`, `platforms` |
| email | `email`, `localPart`, `domain`, `mx`, `mailProvider`, `acceptsMail`, `hasMailRecords`, `domainHasWebsite`, `isFreeProvider`, `isDisposable` |

`domainHasWebsite` is `null` when the DNS lookup failed. SPF, DKIM, DMARC, MTA-STS, TLS-RPT, and BIMI are in `/api/scan` under `dns`.

Each platform is `{ found, label, profileUrl, data }`. If the lookup itself failed, `found` is false and it also has `timedOut: true` or `error`. Do not read that as not found.

## /api/scan

`target` (public domain name, public IP address, or `self`), required. 5 per minute.

Returns `{ kind, target, verified, score, grade, verdict, findings, exposure, intel?, network?, web?, dns?, rdap?, certs? }`. For an IP address, includes `network` (geo, ASN, reverse DNS) and `exposure` (Shodan InternetDB for IPv4). For a domain, includes `exposure`, `web` (HTTP redirect, security headers, `security.txt`), `dns` (`dnssec`, `caa`, `mx`, `spf`, `dkim`, `dmarc`, `isSpoofable`, `mtaSts`, `tlsRpt`, `bimi`), `rdap`, and `certs` (`crt.sh`). When optional threat-intelligence keys are configured on the server, `intel` includes cached results from VirusTotal, AbuseIPDB, GreyNoise, and urlscan.io.

In `dns`, `null` means the lookup failed, not that nothing exists. `dkim.failedCount` counts selectors not checked.

400 for an invalid or private/reserved target (including DNS rebinding), 404 if the domain does not exist.

## /api/leak

Your own request: `ip`, `httpProtocol`, `tlsVersion`, `tlsCipher`, `clientTcpRtt`, `colo`, and `headers`. `cookie`, `authorization`, and Cloudflare Access tokens are removed. No parameters. 30 per minute.
