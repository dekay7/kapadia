---
title: Self-hosting curl ip
desc: run curl ip on your own domain
order: 22
was: curl-ip-selfhost
---
Make `curl yourdomain.com` print the caller's IP address, using a Cloudflare Worker.

You need a domain whose DNS is on Cloudflare (with a proxied record for it), a free Cloudflare account and Node.js.

## Steps

1. Install Wrangler and sign in.

```bash
npm install -g wrangler
wrangler login
```

2. Put [`http-handler.js`](/curl-ip/http-handler.js) and [`wrangler-http.toml`](/curl-ip/wrangler-http.toml) in a new folder. In the `.toml` file, replace `yourdomain.com` with your domain.

3. In the Cloudflare dashboard, open your domain, go to **SSL/TLS**, then **Edge Certificates**, and turn off **Always Use HTTPS**. Otherwise plain HTTP requests are redirected before the Worker sees them. The Worker redirects everything else to HTTPS itself.

4. Deploy from that folder.

```bash
wrangler deploy --config wrangler-http.toml
```

This answers `curl`, `wget` and HTTPie over plain HTTP, which is what `curl yourdomain.com` uses.

## HTTPS too

If your site is on Cloudflare Pages, add [`middleware.js`](/curl-ip/middleware.js) to it as `functions/_middleware.js`. It does the same for HTTPS requests, and for PowerShell.
