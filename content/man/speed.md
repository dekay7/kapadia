---
title: Speed test
desc: measure download, upload, and latency
order: 12
---
## Results

| Result | How it is measured |
|---|---|
| download | 4 parallel streams looping for 10 seconds, measuring steady-state speed after initial ramp-up |
| upload | 4 parallel streams for 10 seconds, adapting chunk size from 32 KB to 25 MB and measuring confirmed bytes over the steady-state window |
| ping | median network round trip of up to 20 small HTTPS requests (10 on high-latency links), ignoring the first 3 and subtracting Cloudflare's server processing time |
| jitter | average change between consecutive round trips |
| packet loss | share of ping requests that failed or took over 5 seconds. These are HTTP requests, not packets |
| edge | the Cloudflare location that answered |
| ttfb, dns, tls | from your browser's resource timing, shown only when it reports them |
| connection type, bandwidth hint | your browser's own estimate, where it has one |

Speeds are in megabits per second. They measure your path to the nearest Cloudflare location, not to any other server. A test can use a lot of data on a fast connection. The stop button ends it.

## Terminal script

Run from a shell (needs `curl`, `awk`, and `dd`):

```sh
curl -O https://kapadia.org/tools/speed/kapadia-speed.sh
sh kapadia-speed.sh
```

Or pipe it directly with `curl -sL https://kapadia.org/tools/speed/kapadia-speed.sh | sh`.

## Privacy

Your browser sends the test traffic straight to `speed.cloudflare.com`. Cloudflare sees your IP address, your browser's user agent, and that the request came from kapadia.org (the referrer). The page also asks `/api/info` for your IP, network, and location to show next to the results. This site does not send or save your results.
