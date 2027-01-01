---
title: JSON API
desc: the endpoints behind the tools
order: 21
was: api-reference
---

The server-backed tools on kapadia.org can also be called directly from scripts or AI assistants as simple JSON endpoints, with no account or API key needed.

## Quick start

Every endpoint uses a standard `GET` request and returns uncached JSON. For example:

```sh
curl "https://kapadia.org/api/info"
curl "https://kapadia.org/api/dns?domain=example.com"
```

See the [API reference](/api/) for every endpoint, parameter, response field, and error. Programs can read [openapi.json](/openapi.json). You can also connect an AI assistant to `https://kapadia.org/mcp`.

## Privacy

To answer a request, kapadia.org may ask outside services about what you look up. The site does not log your requests. Threat results for scans and links are cached for 6 hours. Scans of your own address are not cached.
