---
title: Supply chain auditor
desc: audit third-party scripts on a page
order: 10
---
Fetches a page and checks every script and stylesheet it loads from another origin. A script like that can read whatever you type on the page. Subresource Integrity (SRI), an `integrity` attribute holding a hash, makes the browser refuse a changed file.

## What is checked

- **sri**: whether the page declares a hash, and whether the fetched file matches it.
- **consensus**: the file is fetched twice and compared. Skipped when SRI already matched.
- **npm match**: for cdnjs files, the hash cdnjs publishes is compared. For jsDelivr and unpkg the npm registry only hashes the whole package, so it cannot be compared with one file.

## Risk per resource

| Signal | Points |
|---|---|
| no SRI | 10 |
| SRI does not match | 40 |
| differs from the cdnjs hash | 20 |
| two fetches differ | 25 |
| matches the cdnjs hash but has no SRI | -5 |

40 or more is critical, 20 high, 10 medium, below that low. A resource that could not be fetched is unknown.

## Page risk

The points are added up, then multiplied by 1.5 if the page has a payment form, or by 1.2 if it has a login form. Over 60 is critical, over 30 high, over 10 medium, otherwise low. It is unknown instead of low when some resources could not be checked. Forms are spotted by their field names and types.

## Limits

- Only tags in the page's HTML are seen. Scripts added later by JavaScript are not, and neither are files from the same origin.
- At most 20 resources total, and at most 4 per external origin. The rest are counted, and the page risk is then unknown instead of low. The first 128 KB of HTML is read.
- Files over 256 KB cannot be verified. They are reported as not checked.
- A file can differ between two fetches for harmless reasons, and a CDN can serve you something other than what it served the auditor.
- 5 audits per minute.

## Privacy

Cloudflare's edge fetches the page and its resources, so their servers do not see your IP address. It also asks Cloudflare DNS about each hostname, and the npm registry or cdnjs about files hosted on those CDNs.
