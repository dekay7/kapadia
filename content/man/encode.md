---
title: Encoder
desc: encode and decode base64, url, hex, html
order: 14
---
Encoding is not encryption. Anyone can reverse it.

- Text is handled as UTF-8. When decoded base64 or hex is not valid text, you get a warning and the unreadable bytes are replaced.
- base64 decode also accepts the URL-safe alphabet, line breaks, and missing padding.
- url encode escapes what is not allowed inside one URL component, including `/`, `?`, and `&`.
- hex decode accepts `4869`, `48 69`, `48:69`, `0x48 0x69`, and `\x48\x69`.
- html entity encode escapes only `&`, `<`, `>`, and the non-breaking space. It does not escape quotes, so do not use its output inside an attribute.
- html entity decode reads numeric entities and common named ones. Others are left as they are.

Everything runs in your browser.
