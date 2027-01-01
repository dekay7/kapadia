---
title: curl kapadia.org
desc: print your public ip from a terminal
order: 20
was: curl-ip
---

Prints your current public IP address in plain text when requested from a terminal.

## How to use it

Run this command in your terminal:

```sh
curl kapadia.org
```

You can also ask specifically for IPv4 or IPv6:

```sh
curl -4 kapadia.org
curl -6 kapadia.org
```

Works with `curl`, `wget`, `http` (HTTPie), and PowerShell. `curl -6` only works if your network has IPv6.

## Privacy

Returns only the IP address your request came from. Nothing is logged or stored.
