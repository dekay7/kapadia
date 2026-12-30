---
title: DNS lookup
desc: look up a domain's dns records
order: 9
---
| Type | Meaning |
|---|---|
| A, AAAA | IPv4 and IPv6 addresses |
| CNAME | alias for another name |
| MX | mail servers, with priority |
| NS | name servers |
| TXT | text records such as SPF and domain verification |
| SOA | zone details |

Only types with records are shown. TTL is how many seconds the answer may still be cached. You can paste a URL. The name needs at least two parts, such as `example.com`.

Answers come from Cloudflare's resolver and may lag behind a recent change. If a lookup fails and nothing was found, you get an error, not an empty result. If only some types fail, they are listed as not checked. 20 lookups per minute.

## Privacy

Cloudflare's edge sends the domain to `cloudflare-dns.com`. The domain's name servers do not see your IP address.
