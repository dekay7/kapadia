---
title: Email header analyzer
desc: check if an email is genuine
order: 6
---
Paste the headers or the full source. Only the header block is read, up to 1 MB.

## Authentication

SPF says whether the sending server may send for the domain. DKIM says whether the message still matches its signature. A message can have several, and one that passes is enough. DMARC says whether either of those passed for the domain in From, and what the domain wants done if not.

The results are read from the topmost `Authentication-Results` header, which your mail provider adds. The tool does not verify anything itself, so headers from an untrusted source can claim anything. Anything other than pass, including `none`, `neutral`, `temperror`, and `permerror`, counts as not passing.

A DMARC pass with policy `none` means the domain only monitors spoofed mail and does not block it.

## Score

The score starts at 100.

| Problem | Points |
|---|---|
| no authentication results at all (replaces the next three rows) | -15 |
| SPF fail / softfail / missing or other | -15 / -8 / -5 |
| DKIM fail / missing or other | -20 / -10 |
| DMARC fail / missing or other | -25 / -15 |
| display name shows a different domain | -30 |
| DKIM signing domain differs from From | -15 |
| Return-Path domain differs from From | -10 |
| Reply-To domain differs from From | -5 |
| Message-ID domain differs from From | -5 |
| no hop was encrypted | -20 |
| some hops were not encrypted | -10 |
| a hop held the message over 24 hours / over 2 hours | -10 / -5 each |

Domains are compared by organisation: `mail.example.com` matches `example.com`, `example.net` does not.

| Score | Grade |
|---|---|
| 90 to 100 | A |
| 75 to 89 | B |
| 55 to 74 | C |
| 35 to 54 | D |
| 0 to 34 | F |

The verdict never says an email looks genuine unless SPF, DKIM, and DMARC all passed and the display name shows no other domain.

## Limits

Lookalike domains such as `examp1e.com` are not detected. Read the From address yourself. Received headers below your own provider's can be forged.

## Privacy

Parsing and scoring happen in your browser. Nothing is sent unless you press **check sender ip & domain**. That sends the originating IP address and the sender's domain to `/api/scan`, and may send the mail server's reverse DNS name to `/api/dns` to confirm it. Headers and body are not sent. The result shows location, registration age, and reputation, not the site's security grade, which says nothing about one email. See [the security scan docs](/docs/scan/) for who is asked.
