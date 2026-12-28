---
title: OSINT lookup
desc: look up a username or email address
order: 12
---
Looks up public information for people and email addresses. With **auto**, an address with `@` is checked as an email and anything else as a username. 5 lookups per minute.

For IP addresses and domain names, use [scan](/scan/).

A check that fails or times out is reported as such. It does not mean nothing exists.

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
