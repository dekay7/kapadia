---
title: curl kapadia.org
desc: print your public ip from a terminal
order: 20
was: curl-ip
---
```bash
curl kapadia.org
```

In PowerShell:

```powershell
irm kapadia.org
```

The reply is your IP address as plain text. It works over HTTP and HTTPS. To choose the address family:

```bash
curl -4 kapadia.org
```

```bash
curl -6 kapadia.org
```

The plain text reply is sent to `curl`, `wget`, HTTPie and PowerShell, recognised by their user agent. Anything else gets the web page. The `X-IP-Version` header says `v4` or `v6`.

For location and network too, use [`/api/info`](/docs/api/). To run your own, see [selfhost](/docs/selfhost/).
