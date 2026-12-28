---
title: Speed test
desc: measure download, upload and latency
order: 1
---
## Results

| Result | How it is measured |
|---|---|
| download | 4 parallel streams for 10 seconds |
| upload | 4 parallel streams for 10 seconds, in requests of 100 KB to 15 MB. Speed is bytes sent over the time of successful requests, times the number of working streams |
| ping | mean round trip of 20 small HTTPS requests, ignoring the first 3 |
| jitter | standard deviation of those round trips |
| packet loss | share of the 20 requests that failed or took over 3 seconds. These are HTTP requests, not packets |
| edge | the Cloudflare location that answered |
| ttfb, dns, tls | from your browser's resource timing, shown only when it reports them |
| connection type, bandwidth hint | your browser's own estimate, where it has one |

Speeds are in megabits per second. They measure your path to the nearest Cloudflare location, not to any other server. A test can use a lot of data on a fast connection. The stop button ends it.

## Terminal script

Run from a shell (needs `curl`, `awk` and `dd`):

```sh
curl -O https://kapadia.org/tools/speed/kapadia-speed.sh
sh kapadia-speed.sh
```

Or pipe it directly with `curl -sL https://kapadia.org/tools/speed/kapadia-speed.sh | sh`.

## Privacy

Your browser sends the test traffic straight to `speed.cloudflare.com`. Cloudflare sees your IP address, your browser's user agent and that the request came from kapadia.org (the referrer). The page also asks `/api/info` for your IP, network and location to show next to the results. This site does not send or save your results.
