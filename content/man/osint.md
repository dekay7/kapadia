---
title: OSINT lookup
desc: look up an ip, domain, username, or email
order: 12
---
Looks up public information. With **auto** the input decides the type. Pick one yourself if the guess is wrong. 5 lookups per minute.

A check that fails or times out is reported as such. It does not mean nothing exists.

## IP address

Location, network owner, ASN, and reverse DNS name. The first three come from `ipwho.is`, or `ipapi.co` if that fails. The reverse DNS name comes from Cloudflare DNS. The location of an address is an estimate.

**my ip** uses what Cloudflare already knows about your connection. No other service is asked, and no reverse DNS name is looked up.

## Domain

Registration details from `rdap.org`, DNS records from Cloudflare DNS, and names found in certificate transparency logs from `crt.sh` (first 40). Not every registry offers RDAP, and `crt.sh` is often slow.

"spoofable" means the domain has no DMARC policy of `quarantine` or `reject`, or its SPF record contains `+all`. Only `_dmarc.` under the name you gave is read, so a subdomain covered by its parent's policy shows as spoofable.

## Username

Checks GitHub, GitLab, Hacker News, Docker Hub, and npm. npm is searched for public packages the name maintains, so an account with no packages shows as not found. The same name on two sites need not be the same person.

## Email

Nothing is sent to the address. The domain is checked through Cloudflare DNS:

- mail servers, SPF, and DMARC. SPF DNS lookups are counted against the limit of 10, without following included records
- DKIM keys under 12 common selector names: `default`, `google`, `k1`, `selector1`, `selector2`, `mail`, `dkim`, `mandrill`, `mailjet`, `pm`, `sendgrid`, `sparkpost`. Other names may exist. RSA keys under 2048 bits are marked weak
- MTA-STS, TLS-RPT, and BIMI records. Policy files are not fetched
- free and disposable providers, from short built-in lists

This does not show whether the mailbox exists.

## Privacy

The services above are asked from Cloudflare's edge and do not see your IP address. They do see what you look up.
