---
title: Browser fingerprint
desc: see what your browser reveals
order: 14
---
What a site you visit can learn about you. Each value is common, but together they can be enough to recognise your browser again without cookies, even if you change your IP address.

| Group | Contents |
|---|---|
| network | IP address, HTTP and TLS version, TLS cipher, TCP round trip, and the Cloudflare location, as seen by the server |
| headers | the HTTP headers your browser sent |
| browser | what a script can read: user agent, platform, languages, screen and window size, timezone, processor threads, memory, and graphics card (WebGL) |

"not reported" means your browser or the server did not give a value. This is not every fingerprinting method (canvas, fonts, and audio are not tried) and no uniqueness score is worked out.

The headers shown leave out `cookie` and `authorization`, and a few added by Cloudflare. 30 requests per minute.

## Privacy

The page calls `/api/leak`, which returns your request to you. The browser group is read in the page and not sent. No third party is contacted and nothing is saved.
