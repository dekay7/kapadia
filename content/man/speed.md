---
title: Speed test
desc: measure download, upload, and latency
order: 1
---
## Results

| Result | How it is measured |
|---|---|
| download | 6 parallel streams for up to 10 seconds, finishing early (after 4.5 seconds) once the speed stabilizes, measuring steady-state speed after initial ramp-up |
| upload | 6 parallel streams for up to 10 seconds, finishing early (after 4.5 seconds) once the speed stabilizes, adapting chunk size from 32 KB to 25 MB and measuring confirmed bytes over the steady-state window |
| ping | median network round trip of up to 20 small HTTPS requests (10 on high-latency links), ignoring the first 3 and subtracting Cloudflare's server processing time |
| jitter | average change between consecutive round trips |
| packet loss | share of ping requests that failed or took over 5 seconds. These are HTTP requests, not packets |
| test server | the Cloudflare location that answered |
| first byte (ttfb), dns lookup, encryption (tls) | from your browser's resource timing, shown only when it reports them |

Speeds are in megabits per second. They measure your path to the nearest Cloudflare location, not to any other server. A test can use a lot of data on a fast connection. The stop button ends it.

## Terminal script

Run from a shell (needs `curl`, `awk`, and `dd`):

```sh
curl -O https://kapadia.org/tools/speed/kapadia-speed.sh
sh kapadia-speed.sh
```

Or pipe it directly with `curl -sL https://kapadia.org/tools/speed/kapadia-speed.sh | sh`.

The script also runs 6 parallel streams over separate HTTP/1.1 connections with staged chunk sizes, which can read higher on fast links than browsers sharing an HTTP/2 or HTTP/3 connection.

## Privacy

Your browser sends the test traffic straight to `speed.cloudflare.com`. Cloudflare sees your IP address, your browser's user agent, and that the request came from kapadia.org (the referrer). The page also asks `/api/info` for your IP, network, and location to show next to the results. This site does not send or save your results.
