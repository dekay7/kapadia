---
title: Link inspector
desc: see where a link goes before you open it
order: 2
---
The site follows the link from Cloudflare's network, so the target does not see your IP address. A bare host is treated as `https://`.

## Score

The score starts at 100.

| Signal | Points |
|---|---|
| the URL you entered uses HTTP | -20 |
| the final destination uses HTTP | -20 |
| a redirect goes from HTTPS to HTTP | -30 |
| the URL uses a raw IP address | -25 |
| a domain redirects to a raw IP address | -20 |
| punycode (`xn--`) in the hostname you entered | -15 |
| 4 or 5 redirects | -5 |
| 6 or more redirects | -10 |
| redirect to another domain | -8 each, at most -20 |
| domain registered under 30 days ago | -25 |
| domain registered 30 to 89 days ago | -15 |
| domain registered 90 to 364 days ago | -5 |
| domain expires in under 30 days | -10 |
| registration record not found or unavailable | -15 |
| top-level domain that is often abused | -10 |
| HTML meta refresh redirect | -10 |
| JavaScript redirect on the final page | -5 |
| HTTPS site without HSTS | -5 |
| no `X-Content-Type-Options` header | -3 |

A known link shortener is noted but costs nothing.

| Score | Grade | Verdict |
|---|---|---|
| 85 to 100 | A | looks safe |
| 70 to 84 | B | likely safe |
| 50 to 69 | C | exercise caution |
| 30 to 49 | D | suspicious |
| 0 to 29 | F | high risk |

**No grade is shown when the destination could not be checked:** it was unreachable, blocked, answered with status 400 or higher, or the chain did not reach a final page. The signals found on the way are still listed.

## Limits

- A grade is not a safety guarantee. The page is not checked against a blocklist or scanned for malware.
- JavaScript redirects are detected by pattern and not followed. Only the first 16 KB of the page is read.
- The site may show this tool a different page than it shows you.
- At most 10 requests in a chain, 8 seconds each. Private and internal addresses are refused.
- 10 inspections per minute.

## Privacy

Cloudflare's edge requests the URL and each redirect, with a Chrome user agent, and keeps the site's cookies only for that one inspection. It also asks Cloudflare DNS about each hostname and `rdap.org` about the final domain. Anything secret in the URL, such as a sign-in token, reaches the target.
